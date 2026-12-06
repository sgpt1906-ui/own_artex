#!/usr/bin/env python3
"""Trusted offline age-bundle restore into a fresh private staging directory.

No tar.extract/extractall; only known regular paths are copied with byte/object
budgets, then every indexed blob and quarantined sample is hash-verified.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile

from quarantine import opaque, Store


def allowed(name):
    parts=PurePosixPath(name).parts
    if not parts or name.startswith('/') or '\\' in name or any(p in ('','.','..') for p in name.split('/')): return False
    if parts in (('index','evidence.sqlite3'),('index','manifest.json')): return True
    try:
        if len(parts)==2 and parts[0]=='blobs': opaque(parts[1]); return True
        if len(parts)==3 and parts[0]=='samples':
            opaque(parts[1])
            if parts[2] in ('payload','metadata.json'): return True
            if parts[2].startswith('analysis-') and parts[2].endswith('.json'):
                opaque(parts[2][9:-5]); return True
    except ValueError: pass
    return False


def restore(archive_path,destination,max_bytes=10*1024**3,max_objects=200000):
    destination=Path(destination)
    if not destination.is_absolute() or destination.exists() or any(p.is_symlink() for p in destination.parents):
        raise ValueError('fresh private restore destination required')
    destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.restore-',dir=destination.parent) as temporary:
        stage=Path(temporary); used=count=0; seen=set()
        with tarfile.open(archive_path,'r:') as archive:
            for member in archive:
                if member.isdir() and member.name in ('index','samples','blobs'): continue
                if not member.isfile() or not allowed(member.name) or member.name in seen:
                    raise ValueError('unsupported archive member')
                seen.add(member.name); used+=member.size; count+=1
                if member.size<0 or used>max_bytes or count>max_objects: raise ValueError('restore capacity')
                target=stage/member.name
                parent=stage
                for part in PurePosixPath(member.name).parts[:-1]:
                    parent=parent/part; parent.mkdir(mode=0o700,exist_ok=True)
                source=archive.extractfile(member)
                if source is None: raise ValueError('missing archive member')
                with source,target.open('xb') as output:
                    shutil.copyfileobj(source,output,1024**2)
                    output.flush(); os.fsync(output.fileno())
                target.chmod(0o600)
        manifest=json.loads((stage/'index/manifest.json').read_text())
        if not isinstance(manifest,dict) or manifest.get('version')!=1 or not isinstance(manifest.get('blobs'),list):
            raise ValueError('invalid checkpoint manifest')
        dbpath=stage/'index/evidence.sqlite3'
        from contextlib import closing
        with closing(sqlite3.connect('file:'+str(dbpath)+'?mode=ro',uri=True)) as db:
            if db.execute('PRAGMA integrity_check').fetchone()!=('ok',): raise ValueError('invalid restored database')
            rows=db.execute('SELECT id,sha256,length FROM blobs ORDER BY id').fetchall()
            indexed=[{'id':r[0],'sha256':r[1],'length':r[2]} for r in rows]
            if manifest['blobs']!=indexed: raise ValueError('checkpoint index mismatch')
        expected=set()
        for entry in manifest['blobs']:
            identity=opaque(entry['id']); expected.add(identity)
            path=stage/'blobs'/identity
            digest=hashlib.sha256()
            with path.open('rb') as source:
                for chunk in iter(lambda:source.read(1024**2),b''): digest.update(chunk)
            if path.stat().st_size!=entry['length'] or digest.hexdigest()!=entry['sha256']:
                raise ValueError('restored evidence integrity mismatch')
        actual={p.name for p in (stage/'blobs').iterdir()} if (stage/'blobs').exists() else set()
        if actual!=expected: raise ValueError('unexpected evidence object')
        samples=Store(stage/'samples')
        for directory in samples.root.iterdir():
            if directory.name.startswith('.'): continue
            metadata,payload=samples.item(directory.name)
            digest=hashlib.sha256()
            with payload.open('rb') as source:
                for chunk in iter(lambda:source.read(1024**2),b''): digest.update(chunk)
            if digest.hexdigest()!=metadata['sha256']: raise ValueError('restored sample integrity mismatch')
            payload.chmod(0o400)
        evidence=stage/'evidence'; evidence.mkdir(mode=0o700)
        (stage/'blobs').mkdir(mode=0o700,exist_ok=True)
        os.rename(stage/'blobs',evidence/'blobs')
        os.rename(dbpath,evidence/'evidence.sqlite3')
        # Worker credentials must be freshly provisioned after restoring controller
        # state; old in-flight actions are ambiguous and never silently replayed.
        with closing(sqlite3.connect(evidence/'evidence.sqlite3')) as db:
            with db:
                db.execute('DELETE FROM worker_keys')
                db.execute("UPDATE operations SET state='ambiguous' WHERE state='running'")
        (stage/'index/manifest.json').unlink(); (stage/'index').rmdir()
        os.rename(stage,destination)
        # TemporaryDirectory tolerates its original path having been renamed.
        directory=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    return {'restored':True,'sequence':manifest['sequence'],'objects':count}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--encrypted-bundle',required=True)
    parser.add_argument('--identity-file',required=True)
    parser.add_argument('--destination',required=True)
    args=parser.parse_args(); os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='artex-decrypt-') as temporary:
        archive=Path(temporary)/'private.tar'
        result=subprocess.run(['age','-d','-i',args.identity_file,'-o',str(archive),args.encrypted_bundle],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=600)
        if result.returncode: raise ValueError('checkpoint decryption failed')
        restore(archive,args.destination)
    print('Private evidence restore completed; identifiers withheld')

if __name__=='__main__':
    try: main()
    except Exception: raise SystemExit('Private evidence restore rejected; no active state replaced') from None
