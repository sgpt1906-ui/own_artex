#!/usr/bin/env python3
"""Trusted host encrypted checkpoint uploader; no Drive authority in controller.

Remote cursor advances only after encrypted upload AND remote size verification.
Uses an existing private rclone config and age recipient. No credentials in args.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import uuid

from evidence_store import EvidenceStore
from quarantine import Store


def command(args,timeout=300):
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout)
    if result.returncode: raise ValueError('checkpoint command failed: '+Path(args[0]).name+' '+args[1]+' exit='+str(result.returncode))
    return result.stdout


def publish(state,remote,recipient_file):
    state=Path(state)
    store=EvidenceStore(state/'evidence')
    try:
        samples=Store(state/'samples')
        recipient_file=Path(recipient_file)
        if recipient_file.is_symlink() or recipient_file.stat().st_mode&0o077:
            raise ValueError('private recipient configuration required')
        # No identity/private decryption key is needed by the uploader.
        recipient=recipient_file.read_text().strip()
        if not recipient.startswith('age1') or len(recipient)>8192 or any(c.isspace() for c in recipient):
            raise ValueError('invalid age recipient')
        if not remote or remote.startswith('-') or ':' not in remote or '\n' in remote:
            raise ValueError('fixed rclone remote required')
        files=[p for p in store.blobs.iterdir() if p.is_file() and not p.is_symlink()]
        files += [p for p in samples.root.glob('*/*') if p.is_file() and not p.is_symlink()]
        estimated=sum(p.stat().st_size+4096 for p in files)+store.root.joinpath('evidence.sqlite3').stat().st_size+16*1024**2
        if shutil.disk_usage(state).free < 2*estimated+64*1024**2:
            raise ValueError('insufficient local checkpoint headroom')
        identity=str(uuid.uuid4())
        with tempfile.TemporaryDirectory(prefix='artex-evidence-',dir=state) as temporary:
            temporary=Path(temporary)
            snapshot=temporary/'snapshot'
            manifest=store.checkpoint(snapshot)
            payload=temporary/'evidence.tar'
            with tarfile.open(payload,'w') as archive:
                archive.add(snapshot,arcname='index',recursive=True)
                for entry in manifest['blobs']:
                    path=store.blobs/entry['id']
                    if path.is_symlink() or not path.is_file(): raise ValueError('invalid checkpoint blob')
                    digest=hashlib.sha256()
                    with path.open('rb') as source:
                        for chunk in iter(lambda:source.read(1024**2),b''): digest.update(chunk)
                    if path.stat().st_size!=entry['length'] or digest.hexdigest()!=entry['sha256']:
                        raise ValueError('checkpoint blob integrity mismatch')
                    archive.add(path,arcname='blobs/'+entry['id'],recursive=False)
                # Samples/reports publish atomically. Take the store lock while
                # enumerating so incomplete imports/reports are never archived.
                import fcntl
                fd=os.open(samples.root/'.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as lock:
                    fcntl.flock(lock,fcntl.LOCK_EX)
                    for directory in samples.root.iterdir():
                        if directory.name.startswith('.'): continue
                        metadata,path=samples.item(directory.name)
                        digest=hashlib.sha256()
                        with path.open('rb') as source:
                            for chunk in iter(lambda:source.read(1024**2),b''): digest.update(chunk)
                        if digest.hexdigest()!=metadata['sha256']: raise ValueError('checkpoint sample integrity mismatch')
                        for child in directory.iterdir():
                            if child.name.startswith('.'): continue
                            if child.is_symlink() or not child.is_file(): raise ValueError('invalid sample object')
                            archive.add(child,arcname='samples/'+directory.name+'/'+child.name,recursive=False)
            encrypted=temporary/(identity+'.tar.age')
            command(['age','-r',recipient,'-o',str(encrypted),str(payload)],timeout=600)
            if not remote.startswith(':local:'):
                quota=json.loads(command(['rclone','about',remote.split(':',1)[0]+':','--json'],timeout=60))
                required=encrypted.stat().st_size+16*1024**2
                if type(quota.get('free')) is not int or quota['free']<required:
                    raise ValueError('remote checkpoint capacity unavailable or exhausted')
            destination=remote.rstrip('/')+'/'+encrypted.name
            command(['rclone','copyto',str(encrypted),destination,'--retries','3','--low-level-retries','5'],timeout=600)
            info=json.loads(command(['rclone','lsjson',destination,'--stat'],timeout=60))
            if not isinstance(info,dict) or info.get('Size')!=encrypted.stat().st_size:
                raise ValueError('remote checkpoint verification failed')
            expected=hashlib.sha256()
            with encrypted.open('rb') as source:
                for chunk in iter(lambda:source.read(1024**2),b''): expected.update(chunk)
            verified=command(['rclone','hashsum','SHA-256',destination,'--download'],timeout=600).decode().split()
            if not verified or verified[0].lower()!=expected.hexdigest():
                raise ValueError('remote checkpoint integrity mismatch')
            store.acknowledge(manifest['sequence'],identity)
            return {'bundle_id':identity,'sequence':manifest['sequence'],'encrypted_bytes':encrypted.stat().st_size}
    finally:
        store.db.close()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--state-dir',required=True)
    parser.add_argument('--remote',required=True)
    parser.add_argument('--recipient-file',required=True)
    args=parser.parse_args(); os.umask(0o077)
    publish(args.state_dir,args.remote,args.recipient_file)
    print('Encrypted private evidence checkpoint committed; identifiers withheld')

if __name__=='__main__':
    try: main()
    except Exception: raise SystemExit('Evidence checkpoint failed; local evidence remains at risk') from None
