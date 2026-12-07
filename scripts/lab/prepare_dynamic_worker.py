#!/usr/bin/env python3
"""Trusted Actions bootstrap: derive only one profile/session worker token.

No sample ingress. Master key is removed from the environment and never written
or passed to the runtime. Windows configuration receives an explicit ACL; the
same-account host remains capable of tampering and is not a sandbox.
"""
import argparse
import csv
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from dynamic_sessions import worker_token
from quarantine import opaque


def prepare(directory,sid,profile):
    opaque(sid)
    if profile not in ('android-offline','android-network','windows-host'):raise ValueError('fixed worker profile required')
    master=os.environ.pop('ARTEX_DYNAMIC_WORKER_MASTER','')
    origin=os.environ.pop('ARTEX_ALLOCATED_CONTROLLER_ORIGIN','')
    sha=os.environ.get('GITHUB_SHA','');review=os.environ.get('ARTEX_DYNAMIC_BOUNDARY_REVIEW','')
    if not re.fullmatch('[0-9a-f]{40}',sha) or not re.fullmatch('[0-9a-f]{64}',review):raise ValueError('reviewed source/boundary identities required')
    parsed=urlsplit(origin)
    try:private=ipaddress.ip_address(parsed.hostname) in ipaddress.ip_network('100.64.0.0/10')
    except (ValueError,TypeError):private=False
    if (parsed.scheme!='http' or not private or parsed.port!=8793 or parsed.username or parsed.password
            or parsed.path not in ('','/') or parsed.query or parsed.fragment):raise ValueError('fixed encrypted-tailnet gateway required')
    credential=worker_token(master,sid,profile);del master
    directory=Path(directory)
    if not directory.is_absolute() or directory.exists() or any(p.is_symlink() for p in directory.parents):raise ValueError('fresh private config directory required')
    directory.mkdir(mode=0o700)
    if os.name=='nt':
        system=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32'
        result=subprocess.run([str(system/'whoami.exe'),'/user','/fo','csv','/nh'],capture_output=True,timeout=10,check=True)
        if len(result.stdout)>8192:raise ValueError('bounded local identity required')
        rows=list(csv.reader(io.StringIO(result.stdout.decode())))
        if len(rows)!=1 or len(rows[0])!=2 or not re.fullmatch(r'S-1-[0-9-]{3,180}',rows[0][1]):raise ValueError('canonical local SID required')
        result=subprocess.run([str(system/'icacls.exe'),str(directory),'/inheritance:r','/grant:r',
            '*'+rows[0][1]+':(OI)(CI)F','*S-1-5-18:(OI)(CI)F'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        if result.returncode:raise ValueError('private scoped config ACL failed')
    path=directory/'worker.json'
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)
    descriptor=os.open(path,flags,0o600)
    with os.fdopen(descriptor,'w') as target:
        json.dump({'origin':origin.rstrip('/'),'session_id':sid,'profile':profile,'token':credential,
                   'source_sha':sha,'boundary_review':review},target)
        target.flush();os.fsync(target.fileno())
    return path


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--directory',required=True);parser.add_argument('--session-id',required=True)
    parser.add_argument('--profile',choices=('android-offline','android-network','windows-host'),required=True)
    args=parser.parse_args();os.umask(0o077);prepare(args.directory,args.session_id,args.profile)
    print('Private profile/session-only worker configuration written; origin and authority withheld')


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Dynamic worker bootstrap rejected before sample ingress; private details withheld') from None
