#!/usr/bin/env python3
"""Build a private guest-only read-only bootstrap ISO. UNVERIFIED.

Does not download Windows/virtio media, start a VM or grant virtualization rights.
No PAT, Drive, controller credential or host path is placed in the ISO. The token
is specific to the offline guest COM1 channel, not accepted by other services.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from quarantine import opaque


def build(directory,sid):
    directory=Path(directory);opaque(sid)
    if any(character in str(directory) for character in (',','\n','\r','\x00')):raise ValueError('QEMU bootstrap path delimiters denied')
    if not directory.is_absolute() or directory.exists() or any(parent.is_symlink() for parent in directory.parents):
        raise ValueError('fresh absolute private bootstrap directory required')
    if not shutil.which('xorriso'):raise ValueError('reviewed ISO authoring tool required')
    directory.mkdir(mode=0o700);token=secrets.token_urlsafe(48)
    key=directory/'guest-token';key.write_text(token);key.chmod(0o600)
    source=Path(__file__).with_name('windows_guest_agent.ps1')
    if not source.is_file():raise ValueError('reviewed guest agent source unavailable')
    agent_digest=hashlib.sha256(source.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='.seed-',dir=directory) as temporary:
        root=Path(temporary);shutil.copyfile(source,root/'artex-agent.ps1')
        (root/'artex-bootstrap.json').write_text(json.dumps({'version':1,'session_id':sid,'token':token,'agent_sha256':agent_digest}))
        (root/'START.txt').write_text('BUILD ONLY / UNVERIFIED\nUse a disposable ordinary-user Windows account, not an administrator.\nFrom this read-only CD, run PowerShell -NoProfile -File .\\artex-agent.ps1 -ConfigPath .\\artex-bootstrap.json\nDo not change machine-wide execution policy or bypass security controls.\nNo host account or infrastructure credentials belong in this guest.\n')
        iso=directory/'bootstrap.iso'
        result=subprocess.run(['xorriso','-as','mkisofs','-quiet','-iso-level','3','-J','-R','-V','ARTEX_GUEST',
                               '-o',str(iso),str(root)],capture_output=True,timeout=120)
        if result.returncode:raise ValueError('private guest bootstrap authoring failed')
        iso.chmod(0o600)
    manifest={'version':1,'session_id':sid,'agent_sha256':agent_digest,
              'iso_sha256':hashlib.sha256(iso.read_bytes()).hexdigest(),'guest_only_authority':True}
    path=directory/'manifest.json';path.write_text(json.dumps(manifest,sort_keys=True));path.chmod(0o600)
    return manifest


def reviewed_iso(directory):
    directory=Path(directory)
    if any(character in str(directory) for character in (',','\n','\r','\x00')):raise ValueError('QEMU bootstrap path delimiters denied')
    if not directory.is_absolute() or any(parent.is_symlink() for parent in (directory,*directory.parents)):
        raise ValueError('private bootstrap directory required')
    if directory.stat().st_uid!=os.getuid() or directory.stat().st_mode&0o077:raise ValueError('private owned bootstrap required')
    manifest=directory/'manifest.json';iso=directory/'bootstrap.iso'
    for path in (manifest,iso,directory/'guest-token'):
        if path.is_symlink() or not path.is_file() or path.stat().st_mode&0o077:raise ValueError('private bootstrap object required')
    value=json.loads(manifest.read_text())
    if value.get('version')!=1 or value.get('guest_only_authority') is not True:raise ValueError('invalid guest bootstrap')
    opaque(value['session_id'])
    if hashlib.sha256(iso.read_bytes()).hexdigest()!=value.get('iso_sha256'):raise ValueError('guest bootstrap integrity mismatch')
    if hashlib.sha256(Path(__file__).with_name('windows_guest_agent.ps1').read_bytes()).hexdigest()!=value.get('agent_sha256'):
        raise ValueError('guest bootstrap does not match reviewed agent source')
    return iso


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--directory',required=True);parser.add_argument('--session-id',required=True)
    args=parser.parse_args();os.umask(0o077);build(args.directory,args.session_id)
    print('Private offline guest bootstrap ISO written; no host credentials and no VM started')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Guest bootstrap preparation rejected; details withheld') from None
