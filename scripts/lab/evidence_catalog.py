#!/usr/bin/env python3
"""Encrypted latest-bundle locator for a dedicated private evidence remote.

No public manifest. Only opaque object IDs, hashes and journal cursors are stored.
The encrypted locator is published after bundle verification, before local ack.
Main application snapshots use a different remote subdirectory and are untouched.
"""
import hashlib
import json
from pathlib import Path
import re
import shutil

from evidence_checkpoint import command
from quarantine import opaque

HEAD='latest-evidence.json.age'


def locator(value):
    if not isinstance(value,dict) or set(value)!={'version','bundle_id','sha256','length','sequence'}:
        raise ValueError('invalid encrypted evidence locator')
    opaque(value['bundle_id'])
    if value['version']!=1 or not isinstance(value['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',value['sha256']):
        raise ValueError('invalid evidence locator integrity')
    if type(value['length']) is not int or not 1<=value['length']<=16*1024**3:
        raise ValueError('invalid evidence bundle capacity')
    if type(value['sequence']) is not int or value['sequence']<0: raise ValueError('invalid evidence cursor')
    return value


def publish_locator(remote,recipient,bundle_id,digest,length,sequence,directory):
    value=locator({'version':1,'bundle_id':bundle_id,'sha256':digest,'length':length,'sequence':sequence})
    directory=Path(directory);plaintext=directory/'locator.json';encrypted=directory/HEAD
    plaintext.write_text(json.dumps(value,sort_keys=True));plaintext.chmod(0o600)
    command(['age','-r',recipient,'-o',str(encrypted),str(plaintext)],timeout=60)
    destination=remote.rstrip('/')+'/'+HEAD
    command(['rclone','copyto',str(encrypted),destination,'--retries','3'],timeout=120)
    expected=hashlib.sha256(encrypted.read_bytes()).hexdigest()
    downloaded=command(['rclone','hashsum','SHA-256',destination,'--download'],timeout=120).decode().split()
    if not downloaded or downloaded[0].lower()!=expected: raise ValueError('encrypted locator verification failed')


def fetch_latest(remote,identity,directory):
    directory=Path(directory);head=directory/HEAD;plain=directory/'locator.json'
    command(['rclone','copyto',remote.rstrip('/')+'/'+HEAD,str(head),'--max-size','64k'],timeout=120)
    if not head.is_file() or not 1<=head.stat().st_size<=65536: raise ValueError('bounded locator required')
    command(['age','-d','-i',str(identity),'-o',str(plain),str(head)],timeout=60)
    if plain.stat().st_size>8192: raise ValueError('locator capacity')
    value=locator(json.loads(plain.read_text()))
    if shutil.disk_usage(directory).free<4*value['length']+64*1024**2:
        raise ValueError('insufficient private download/decrypt/restore disk reserve')
    destination=directory/'bundle.tar.age'
    command(['rclone','copyto',remote.rstrip('/')+'/'+value['bundle_id']+'.tar.age',str(destination),
             '--max-size',str(value['length'])],timeout=600)
    if destination.stat().st_size!=value['length']: raise ValueError('downloaded evidence bundle size mismatch')
    digest=hashlib.sha256()
    with destination.open('rb') as source:
        for chunk in iter(lambda:source.read(1024**2),b''):digest.update(chunk)
    if digest.hexdigest()!=value['sha256']: raise ValueError('downloaded evidence integrity mismatch')
    return value,destination
