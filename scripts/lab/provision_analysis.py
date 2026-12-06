#!/usr/bin/env python3
"""Trusted bootstrap; writes private configs only, never logs tokens.

Worker config is delivered out of band over trusted private provisioning, never
through public Actions inputs/artifacts. This does not itself join a tailnet.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3

from quarantine import opaque


def private_write(path,value):
    path=Path(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as target:
        json.dump(value,target); target.flush(); os.fsync(target.fileno())


def provision(root,workspace,origin):
    root=Path(root)
    if not root.is_absolute() or root.exists(): raise ValueError('fresh absolute private configuration directory required')
    root.mkdir(mode=0o700)
    token=secrets.token_urlsafe(48)
    private_write(root/'controller.json',{'caller_token':token,'workers':{}})
    fd=os.open(root/'caller-token',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as target: target.write(token)
    private_write(root/'client.json',{'origin':origin,'token_file':str(root/'caller-token')})
    return {'controller_config':str(root/'controller.json'),'client_config':str(root/'client.json')}


def provision_worker(state,sid,origin,output,expires_seconds=3600):
    import time
    from evidence_store import EvidenceStore
    opaque(sid)
    if not 60<=expires_seconds<=21600: raise ValueError('worker expiry policy')
    store=EvidenceStore(Path(state)/'evidence')
    session=store.session(sid)
    if session['profile']!='android-fixture' or session['state'] not in ('requested','starting'):
        raise ValueError('worker profile unavailable')
    token=secrets.token_urlsafe(48)
    # Store only token digest; token is restricted to this session and expires.
    with store.lock,store.db:
        store.db.execute('INSERT OR REPLACE INTO worker_keys VALUES (?,?,?,0)',
                         (sid,hashlib.sha256(token.encode()).hexdigest(),int(time.time())+expires_seconds))
    private_write(output,{'origin':origin,'session_id':sid,'token':token})
    store.db.close()


def main():
    parser=argparse.ArgumentParser()
    commands=parser.add_subparsers(dest='command',required=True)
    create=commands.add_parser('controller')
    create.add_argument('--config-dir',required=True); create.add_argument('--workspace',required=True); create.add_argument('--origin',required=True)
    worker=commands.add_parser('worker')
    worker.add_argument('--state-dir',required=True); worker.add_argument('--session-id',required=True)
    worker.add_argument('--origin',required=True); worker.add_argument('--output',required=True)
    args=parser.parse_args(); os.umask(0o077)
    if args.command=='controller': provision(args.config_dir,args.workspace,args.origin)
    else: provision_worker(args.state_dir,args.session_id,args.origin,args.output)
    print('Private analysis configuration created; credentials withheld')

if __name__=='__main__': main()
