#!/usr/bin/env python3
"""Trusted-host startup/final-save integration for private analysis evidence.

Build-only, not enabled in production. Uses a dedicated child remote and never
falls back from failed/corrupt restore to empty state. Existing state is never
replaced. Only explicit allow-empty plus an absent encrypted locator permits a
first installation. No remote deletion or retention policy is implemented.
"""
import argparse
import configparser
import json
import os
from pathlib import Path
import subprocess
import tempfile

from evidence_checkpoint import command,publish
from evidence_catalog import fetch_latest,HEAD
from evidence_restore import restore
from evidence_store import EvidenceStore


def private_file(path):
    path=Path(path)
    info=path.lstat()
    if path.is_symlink() or not path.is_file() or info.st_mode&0o077 or info.st_nlink!=1:
        raise ValueError('private regular configuration required')
    return path


def remote_path(remote):
    if not isinstance(remote,str) or ':' not in remote or remote.startswith(('-',':')) or '\n' in remote or '\r' in remote:
        raise ValueError('dedicated configured remote required')
    config=os.environ.get('RCLONE_CONFIG')
    if not config:raise ValueError('explicit transport configuration required')
    ini=configparser.ConfigParser(interpolation=None);ini.read_string(private_file(config).read_text())
    name,_,suffix=remote.partition(':')
    if name not in ini:
        drives=[section for section in ini.sections() if ini[section].get('type')=='drive']
        if name=='gdrive' and len(drives)==1:name=drives[0]
        else:raise ValueError('configured private remote unavailable')
    if ini[name].get('type')!='drive':raise ValueError('actual Drive backend required for live persistence')
    return name+':'+suffix.rstrip('/')+'/analysis-evidence-v1'


def has_locator(remote):
    # List only a fixed name, never infer an empty remote from an arbitrary
    # transport/permission error. Distinguish no-object from inaccessible Drive.
    command(['rclone','mkdir',remote],timeout=120)
    raw=command(['rclone','lsjson',remote,'--files-only','--max-depth','1','--include',HEAD],timeout=120)
    if len(raw)>65536:raise ValueError('remote locator listing capacity')
    rows=json.loads(raw)
    if not isinstance(rows,list):raise ValueError('remote locator listing unavailable')
    if any(not isinstance(row,dict) or row.get('Name')!=HEAD for row in rows):
        raise ValueError('unexpected remote locator listing')
    if len(rows)>1:raise ValueError('ambiguous remote locator')
    return bool(rows)


def startup(state,remote,identity,allow_empty=False):
    state=Path(state)
    if not state.is_absolute() or state.exists() or any(parent.is_symlink() for parent in state.parents):
        raise ValueError('fresh absolute analysis state required')
    remote=remote_path(remote);identity=private_file(identity)
    state.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not has_locator(remote):
        if not allow_empty:raise ValueError('analysis remote is empty; explicit first-install authorization required')
        state.mkdir(mode=0o700)
        store=EvidenceStore(state/'evidence');store.db.close()
        return {'restored':False,'fresh':True,'remote_cursor':None}
    with tempfile.TemporaryDirectory(prefix='.analysis-download-',dir=state.parent) as directory:
        root=Path(directory);value,encrypted=fetch_latest(remote,identity,root)
        archive=root/'bundle.tar'
        command(['age','-d','-i',str(identity),'-o',str(archive),str(encrypted)],timeout=600)
        if archive.stat().st_size>16*1024**3:raise ValueError('analysis restore size policy')
        restore(archive,state,expected_sequence=value['sequence'])
        store=EvidenceStore(state/'evidence')
        try:
            maximum=store.durability()['local_sequence']
            if maximum!=value['sequence']:raise ValueError('restored journal cursor mismatch')
            # The bundle exists remotely and was hash-verified before extraction.
            store.acknowledge(value['sequence'],value['bundle_id'])
        finally:store.db.close()
        return {'restored':True,'fresh':False,'remote_cursor':value['sequence']}


def save(state,remote,recipient):
    recipient=private_file(recipient)
    return publish(state,remote_path(remote),recipient,publish_catalog=True)


def main():
    parser=argparse.ArgumentParser();commands=parser.add_subparsers(dest='command',required=True)
    start=commands.add_parser('restore');start.add_argument('--identity-file',required=True)
    start.add_argument('--allow-empty',action='store_true')
    finish=commands.add_parser('save');finish.add_argument('--recipient-file',required=True)
    for child in (start,finish):
        child.add_argument('--state-dir',required=True);child.add_argument('--remote',required=True)
    args=parser.parse_args();os.umask(0o077)
    config=os.environ.get('RCLONE_CONFIG')
    if not config:raise ValueError('explicit private transport configuration required')
    private_file(config)
    if args.command=='restore':startup(args.state_dir,args.remote,args.identity_file,args.allow_empty)
    else:save(args.state_dir,args.remote,args.recipient_file)
    print('Trusted private analysis persistence operation complete; account and evidence identities withheld')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        import evidence_checkpoint
        name=Path(str(getattr(exc,'filename',''))).name
        print('::error title=Private analysis persistence::'+json.dumps({'category':type(exc).__name__,'errno':getattr(exc,'errno',None),'missing_tool':name if name in ('age','rclone') else None,'trusted_command':getattr(evidence_checkpoint,'LAST_COMMAND',None)},sort_keys=True))
        raise SystemExit('Private analysis persistence rejected; existing main snapshots untouched') from None
