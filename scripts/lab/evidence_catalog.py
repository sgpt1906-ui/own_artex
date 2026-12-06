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
import os
import selectors
import signal
import subprocess
import time


def bounded_download(remote,destination,maximum,timeout=600):
    """Stream one exact remote object with enforced local byte/time budgets.

    rclone copyto plus --max-size is not supported for single-file sources in
    the hosted distro version. Do not silently remove the size limit: cat is
    pipe-bounded here, with no in-memory whole-object buffering or partial state.
    """
    if type(maximum) is not int or not 1<=maximum<=16*1024**3:raise ValueError('bounded download capacity required')
    destination=Path(destination);process=None;created=False
    try:
        fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);created=True
        with os.fdopen(fd,'wb') as output:
            process=subprocess.Popen(['rclone','cat',remote,'--head',str(maximum+1)],stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL,start_new_session=True)
            deadline=time.monotonic()+timeout;length=0
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout,selectors.EVENT_READ)
                while True:
                    remaining=deadline-time.monotonic()
                    if remaining<=0:raise ValueError('private download deadline')
                    if not selector.select(min(remaining,1)):continue
                    raw=os.read(process.stdout.fileno(),min(65536,maximum-length+1))
                    if not raw:break
                    length+=len(raw)
                    if length>maximum:raise ValueError('private remote object exceeds capacity')
                    output.write(raw)
            process.wait(timeout=max(.01,deadline-time.monotonic()))
            if process.returncode:raise ValueError('private remote object download failed')
            output.flush();os.fsync(output.fileno())
    except BaseException:
        if created:destination.unlink(missing_ok=True)
        raise
    finally:
        if process is not None:
            if process.poll() is None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                process.wait(timeout=10)
            process.stdout.close()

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
    bounded_download(remote.rstrip('/')+'/'+HEAD,head,65536,timeout=120)
    if not head.is_file() or not 1<=head.stat().st_size<=65536: raise ValueError('bounded locator required')
    command(['age','-d','-i',str(identity),'-o',str(plain),str(head)],timeout=60)
    if plain.stat().st_size>8192: raise ValueError('locator capacity')
    value=locator(json.loads(plain.read_text()))
    if shutil.disk_usage(directory).free<4*value['length']+64*1024**2:
        raise ValueError('insufficient private download/decrypt/restore disk reserve')
    destination=directory/'bundle.tar.age'
    bounded_download(remote.rstrip('/')+'/'+value['bundle_id']+'.tar.age',destination,value['length'],timeout=600)
    if destination.stat().st_size!=value['length']: raise ValueError('downloaded evidence bundle size mismatch')
    digest=hashlib.sha256()
    with destination.open('rb') as source:
        for chunk in iter(lambda:source.read(1024**2),b''):digest.update(chunk)
    if digest.hexdigest()!=value['sha256']: raise ValueError('downloaded evidence integrity mismatch')
    return value,destination
