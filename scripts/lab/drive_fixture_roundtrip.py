#!/usr/bin/env python3
"""Trusted controller-job-only Drive proof after a harmless private session.

Append-only dedicated child directory; never overwrites/removes main snapshots.
Secrets arrive only in this separate step, after the session service has exited.
No secret values, remote paths, sample identities or evidence are printed.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from evidence_store import EvidenceStore
from evidence_checkpoint import publish
from evidence_restore import restore

PHASE='configuration'


def command(args,timeout=120):
    result=subprocess.run(args,capture_output=True,timeout=timeout)
    if result.returncode: raise ValueError('trusted persistence command failed')
    return result.stdout


def prepare_identity(raw,recipient,path):
    def candidates(value):
        normalized=value.translate(str.maketrans({'\u2010':'-','\u2011':'-','\u2013':'-','\u2014':'-'}))
        compact=re.sub(r'[\s\"\x27`]+','',normalized)
        return [value+'\n',normalized+'\n',compact+'\n',compact.upper()+'\n']
    pool=candidates(raw.strip())
    try: pool+=candidates(base64.b64decode(raw,validate=True).decode().strip())
    except (ValueError,UnicodeError): pass
    for candidate in pool:
        path.write_text(candidate); path.chmod(0o600)
        result=subprocess.run(['age-keygen','-y',str(path)],capture_output=True,timeout=20)
        if result.returncode==0 and result.stdout.decode().strip()==recipient: return
    raise ValueError('existing age identity/recipient pair rejected')


def main():
    global PHASE
    parser=argparse.ArgumentParser(); parser.add_argument('--state-dir',required=True); args=parser.parse_args()
    os.umask(0o077)
    config=os.environ.pop('ARTEX_DRIVE_RCLONE_CONFIG','')
    identity=os.environ.pop('ARTEX_SNAPSHOT_AGE_IDENTITY','')
    recipient_text=os.environ.pop('ARTEX_SNAPSHOT_AGE_RECIPIENT','')
    remote=os.environ.pop('ARTEX_FIXTURE_DRIVE_REMOTE','gdrive:own_artex_state')
    match=re.search(r'\b(age1[0-9a-z]{20,})\b',recipient_text)
    if not config or not identity or not match or len(identity)>32768: raise ValueError('existing private persistence configuration required')
    recipient=match.group(1)
    with tempfile.TemporaryDirectory(prefix='artex-drive-fixture-') as directory:
        root=Path(directory)
        rclone=root/'rclone.conf'; rclone.write_text(config); rclone.chmod(0o600)
        os.environ['RCLONE_CONFIG']=str(rclone)
        # Reuse existing remote-name resolution without printing account names.
        import configparser
        ini=configparser.ConfigParser(interpolation=None); ini.read_string(config)
        name,separator,path=remote.partition(':')
        if not separator: raise ValueError('fixed Drive remote required')
        if name not in ini:
            drives=[section for section in ini.sections() if ini[section].get('type')=='drive']
            if name=='gdrive' and len(drives)==1: name=drives[0]
            else: raise ValueError('configured Drive remote unavailable')
        if ini[name].get('type')!='drive': raise ValueError('fixture requires actual Drive backend')
        target=name+':'+path.rstrip('/')+'/lab-fixture-evidence'
        key=root/'identity'; prepare_identity(identity,recipient,key)
        pub=root/'recipient'; pub.write_text(recipient); pub.chmod(0o600)
        PHASE='private-fixture-evidence'
        store=EvidenceStore(Path(args.state_dir)/'evidence')
        sessions=store.list_sessions()
        if len(sessions)!=1 or sessions[0]['state']!='finished': raise ValueError('completed harmless session required')
        sid=sessions[0]['session_id']
        rows=store.db.execute('SELECT id,kind FROM blobs WHERE session=?',(sid,)).fetchall()
        if not any(kind=='screenshot' for _,kind in rows): raise ValueError('fixture screenshot missing')
        if not any(kind=='log' and b'counter=1' in store.blob(sid,identity)[1].read_bytes() for identity,kind in rows):
            raise ValueError('fixture counter log missing')
        PHASE='drive-capacity'
        quota=json.loads(command(['rclone','about',name+':','--json']))
        if type(quota.get('free')) is int and quota['free']<32*1024**2: raise ValueError('Drive storage pressure')
        PHASE='encrypted-drive-upload'
        published=publish(Path(args.state_dir),target,pub)
        PHASE='drive-download-and-restore'
        encrypted=root/'downloaded.age'
        command(['rclone','copyto',target+'/'+published['bundle_id']+'.tar.age',str(encrypted)],timeout=300)
        archive=root/'restored.tar'
        command(['age','-d','-i',str(key),'-o',str(archive),str(encrypted)])
        restore(archive,root/'restored')
        restored=EvidenceStore(root/'restored/evidence')
        if restored.session(sid)['state']!='finished': raise ValueError('restored session mismatch')
        for blob_id,_ in rows:
            original=store.blob(sid,blob_id)[1].read_bytes()
            if restored.blob(sid,blob_id)[1].read_bytes()!=original: raise ValueError('restored evidence mismatch')
        restored.db.close(); store.db.close()
        print('PASS: harmless cross-runner Android evidence encrypted to Drive, downloaded, freshly restored and byte-verified; main snapshots untouched')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('::error title=Private Drive fixture::Fixed phase '+PHASE+' failed ('+type(exc).__name__+'); private details withheld')
        raise SystemExit(1) from None
