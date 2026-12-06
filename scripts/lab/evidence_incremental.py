#!/usr/bin/env python3
"""Opt-in incremental encrypted evidence object persistence. BUILD ONLY.

Immutable payload/evidence/report objects upload once per dedicated remote.
Each object and every index is independently age-encrypted with opaque names.
Existing objects are re-read for SHA verification before acknowledging a newer
index: this saves remote writes/storage, not verification download bandwidth.
No deletion, public manifests, main-snapshot changes or automatic activation.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tarfile
import tempfile
import time
import uuid

from evidence_checkpoint import command
from evidence_catalog import publish_locator,fetch_latest
from evidence_restore import allowed,restore
from evidence_store import EvidenceStore
from quarantine import Store,opaque


def sha(path):
    digest=hashlib.sha256()
    with Path(path).open('rb') as source:
        for raw in iter(lambda:source.read(1024**2),b''):digest.update(raw)
    return digest.hexdigest()


def remote_root(remote):
    if not isinstance(remote,str) or ':' not in remote or remote.startswith('-') or '\n' in remote or '\r' in remote:
        raise ValueError('fixed private remote required')
    return remote.rstrip('/')+'/incremental-v1'


def recipient_file(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_mode&0o077:raise ValueError('private recipient file required')
    value=path.read_text().strip()
    if not value.startswith('age1') or len(value)>256 or any(character.isspace() for character in value):
        raise ValueError('single age recipient required')
    return value


def verify_remote(remote,identity,digest,length):
    target=remote+'/objects/'+opaque(identity)+'.age'
    value=json.loads(command(['rclone','lsjson',target,'--stat'],timeout=60))
    if not isinstance(value,dict) or value.get('Size')!=length:raise ValueError('remote immutable object size mismatch')
    actual=command(['rclone','hashsum','SHA-256',target,'--download'],timeout=600).decode().split()
    if not actual or actual[0].lower()!=digest:raise ValueError('remote immutable object integrity mismatch')


def upload_object(store,namespace,remote,path,recipient,directory):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError('private immutable regular object required')
    length=path.stat().st_size;digest=sha(path)
    with store.lock:
        existing=store.db.execute('SELECT remote_id,cipher_sha,cipher_length FROM remote_objects WHERE namespace=? AND plain_sha=? AND plain_length=?',
                                  (namespace,digest,length)).fetchone()
    if existing:
        identity,cipher_sha,cipher_length=existing
        verify_remote(remote,identity,cipher_sha,cipher_length)
        return {'remote_id':identity,'sha256':digest,'length':length,'cipher_sha256':cipher_sha,'cipher_length':cipher_length,'reused':True}
    if shutil.disk_usage(directory).free<2*length+64*1024**2:raise ValueError('immutable object encryption disk reserve')
    identity=str(uuid.uuid4());encrypted=Path(directory)/(identity+'.age')
    command(['age','-r',recipient,'-o',str(encrypted),str(path)],timeout=600)
    if sha(path)!=digest or path.stat().st_size!=length:raise ValueError('source object changed during encryption')
    cipher_sha=sha(encrypted);cipher_length=encrypted.stat().st_size
    if not remote.startswith(':local:'):
        quota=json.loads(command(['rclone','about',remote.split(':',1)[0]+':','--json'],timeout=60))
        if type(quota.get('free')) is not int or quota['free']<cipher_length+16*1024**2:raise ValueError('private remote object storage pressure')
    target=remote+'/objects/'+identity+'.age'
    command(['rclone','copyto',str(encrypted),target,'--retries','3'],timeout=600)
    verify_remote(remote,identity,cipher_sha,cipher_length)
    with store.lock,store.db:
        store.db.execute('INSERT INTO remote_objects VALUES (?,?,?,?,?,?,?)',
            (namespace,digest,length,identity,cipher_sha,cipher_length,int(time.time())))
    encrypted.unlink()
    return {'remote_id':identity,'sha256':digest,'length':length,'cipher_sha256':cipher_sha,'cipher_length':cipher_length,'reused':False}


def _publish(state,remote,recipient_path):
    state=Path(state);remote=remote_root(remote);recipient=recipient_file(recipient_path)
    namespace=hashlib.sha256((remote+'\0'+recipient).encode()).hexdigest();store=EvidenceStore(state/'evidence');samples=Store(state/'samples')
    try:
        with store.lock,store.db:
            store.db.execute('''CREATE TABLE IF NOT EXISTS remote_objects(
 namespace TEXT NOT NULL,plain_sha TEXT NOT NULL,plain_length INTEGER NOT NULL,
 remote_id TEXT NOT NULL,cipher_sha TEXT NOT NULL,cipher_length INTEGER NOT NULL,created INTEGER NOT NULL,
 PRIMARY KEY(namespace,plain_sha,plain_length))''')
        if shutil.disk_usage(state).free<256*1024**2:raise ValueError('private incremental staging reserve')
        with tempfile.TemporaryDirectory(prefix='artex-incremental-',dir=state) as directory:
            directory=Path(directory);snapshot=directory/'index';manifest=store.checkpoint(snapshot)
            if (snapshot/'evidence.sqlite3').stat().st_size>128*1024**2:raise ValueError('incremental index database capacity')
            objects=[];uploaded=reused=0
            def append(path,name,expected_hash=None,expected_length=None):
                nonlocal uploaded,reused
                if not allowed(name):raise ValueError('unsupported immutable object path')
                value=upload_object(store,namespace,remote,path,recipient,directory)
                if expected_hash is not None and (value['sha256']!=expected_hash or value['length']!=expected_length):
                    raise ValueError('indexed object does not match immutable bytes')
                objects.append({'path':name,**value})
                if value['reused']:reused+=1
                else:uploaded+=1
            for entry in manifest['blobs']:
                append(store.blobs/entry['id'],'blobs/'+entry['id'],entry['sha256'],entry['length'])
            fd=os.open(samples.root/'.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                for sample in sorted(samples.root.iterdir()):
                    if sample.name.startswith('.'):continue
                    metadata,payload=samples.item(sample.name)
                    append(payload,'samples/'+sample.name+'/payload',metadata['sha256'],metadata['length'])
                    for child in sorted(sample.iterdir()):
                        if child.name=='payload' or child.name.startswith('.'):continue
                        append(child,'samples/'+sample.name+'/'+child.name)
            if len(objects)>200000:raise ValueError('incremental object index capacity')
            object_index=directory/'objects.json'
            raw=json.dumps({'version':1,'objects':objects},sort_keys=True).encode()
            if len(raw)>64*1024**2:raise ValueError('incremental manifest byte capacity')
            object_index.write_bytes(raw)
            # Refresh only the verified remote-object cache in the frozen
            # database, not sessions/events, so cursor consistency is retained.
            with store.lock:
                cache=store.db.execute('SELECT * FROM remote_objects WHERE namespace=?',(namespace,)).fetchall()
            from contextlib import closing
            with closing(sqlite3.connect(snapshot/'evidence.sqlite3')) as frozen:
                with frozen:frozen.executemany('INSERT OR REPLACE INTO remote_objects VALUES (?,?,?,?,?,?,?)',cache)
            if (snapshot/'evidence.sqlite3').stat().st_size>128*1024**2:raise ValueError('frozen incremental cache database capacity')
            index_estimate=sum(path.stat().st_size+4096 for path in (snapshot/'evidence.sqlite3',snapshot/'manifest.json',object_index))
            if shutil.disk_usage(directory).free<2*index_estimate+64*1024**2:raise ValueError('incremental encrypted index staging reserve')
            bundle_id=str(uuid.uuid4());archive_path=directory/(bundle_id+'.tar')
            with tarfile.open(archive_path,'w') as archive:
                archive.add(snapshot/'evidence.sqlite3',arcname='index/evidence.sqlite3',recursive=False)
                archive.add(snapshot/'manifest.json',arcname='index/manifest.json',recursive=False)
                archive.add(object_index,arcname='objects.json',recursive=False)
            encrypted=directory/(bundle_id+'.tar.age')
            command(['age','-r',recipient,'-o',str(encrypted),str(archive_path)],timeout=600)
            digest=sha(encrypted);length=encrypted.stat().st_size
            if not remote.startswith(':local:'):
                quota=json.loads(command(['rclone','about',remote.split(':',1)[0]+':','--json'],timeout=60))
                if type(quota.get('free')) is not int or quota['free']<length+16*1024**2:raise ValueError('incremental encrypted index remote reserve')
            command(['rclone','copyto',str(encrypted),remote+'/'+encrypted.name,'--retries','3'],timeout=600)
            actual=command(['rclone','hashsum','SHA-256',remote+'/'+encrypted.name,'--download'],timeout=600).decode().split()
            if not actual or actual[0].lower()!=digest:raise ValueError('incremental encrypted index integrity mismatch')
            publish_locator(remote,recipient,bundle_id,digest,length,manifest['sequence'],directory)
            store.acknowledge(manifest['sequence'],bundle_id)
            return {'bundle_id':bundle_id,'sequence':manifest['sequence'],'objects_uploaded':uploaded,'objects_reused':reused,'format':'incremental-v1'}
    finally:store.db.close()


def publish(state,remote,recipient_path):
    state=Path(state)
    if not state.is_absolute() or any(p.is_symlink() for p in (state,*state.parents)) or state.stat().st_mode&0o077 or state.stat().st_uid!=os.getuid():
        raise ValueError('private owned incremental state required')
    fd=os.open(state/'.incremental-uploader.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return _publish(state,remote,recipient_path)


def fetch_restore(remote,identity,destination,max_bytes=10*1024**3,max_objects=200000):
    remote=remote_root(remote);destination=Path(destination)
    if not destination.is_absolute() or destination.exists() or any(parent.is_symlink() for parent in destination.parents):
        raise ValueError('fresh private incremental restore destination required')
    identity=Path(identity)
    if identity.is_symlink() or identity.stat().st_mode&0o077:raise ValueError('private decryption identity required')
    destination.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.incremental-restore-',dir=destination.parent) as directory:
        root=Path(directory);locator,encrypted=fetch_latest(remote,identity,root);index_archive=root/'index.tar'
        command(['age','-d','-i',str(identity),'-o',str(index_archive),str(encrypted)],timeout=600)
        if index_archive.stat().st_size>256*1024**2:raise ValueError('incremental index archive capacity')
        index=root/'index';index.mkdir(mode=0o700);seen=set()
        with tarfile.open(index_archive,'r:') as archive:
            for member in archive:
                if member.name not in ('index/evidence.sqlite3','index/manifest.json','objects.json') or member.name in seen or not member.isfile() or member.size>128*1024**2:
                    raise ValueError('invalid incremental index archive')
                seen.add(member.name);path=root/member.name;path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                source=archive.extractfile(member)
                if source is None:raise ValueError('missing incremental index member')
                with source,path.open('xb') as output:shutil.copyfileobj(source,output,1024**2)
                path.chmod(0o600)
        if seen!={'index/evidence.sqlite3','index/manifest.json','objects.json'}:raise ValueError('incomplete incremental index')
        value=json.loads((root/'objects.json').read_text())
        if not isinstance(value,dict) or set(value)!={'version','objects'} or value['version']!=1 or not isinstance(value['objects'],list) or len(value['objects'])>max_objects:
            raise ValueError('invalid incremental object manifest')
        total=0;names=set();full=root/'restorable.tar'
        with tarfile.open(full,'w') as output:
            output.add(index/'evidence.sqlite3',arcname='index/evidence.sqlite3',recursive=False)
            output.add(index/'manifest.json',arcname='index/manifest.json',recursive=False)
            for item in value['objects']:
                if not isinstance(item,dict) or set(item)!={'path','remote_id','sha256','length','cipher_sha256','cipher_length','reused'}:
                    raise ValueError('invalid incremental object entry')
                name=item['path'];remote_id=opaque(item['remote_id'])
                if not isinstance(name,str) or not allowed(name) or name.startswith('index/') or name in names:raise ValueError('invalid incremental object name')
                names.add(name)
                for field in ('length','cipher_length'):
                    if type(item[field]) is not int or item[field]<0 or item[field]>max_bytes:raise ValueError('incremental object byte policy')
                for field in ('sha256','cipher_sha256'):
                    if not isinstance(item[field],str) or len(item[field])!=64 or any(c not in '0123456789abcdef' for c in item[field]):raise ValueError('invalid incremental object digest')
                total+=item['length']
                if total>max_bytes or shutil.disk_usage(root).free<3*item['length']+64*1024**2:raise ValueError('incremental restore disk reserve')
                cipher=root/'object.age';plain=root/'object.bin'
                command(['rclone','copyto',remote+'/objects/'+remote_id+'.age',str(cipher),'--max-size',str(item['cipher_length'])],timeout=600)
                if cipher.stat().st_size!=item['cipher_length'] or sha(cipher)!=item['cipher_sha256']:raise ValueError('incremental ciphertext integrity mismatch')
                command(['age','-d','-i',str(identity),'-o',str(plain),str(cipher)],timeout=600)
                if plain.stat().st_size!=item['length'] or sha(plain)!=item['sha256']:raise ValueError('incremental plaintext integrity mismatch')
                output.add(plain,arcname=name,recursive=False);cipher.unlink();plain.unlink()
        result=restore(full,destination,max_bytes=max_bytes,max_objects=max_objects,expected_sequence=locator['sequence'])
        if result['sequence']!=locator['sequence']:raise ValueError('incremental restored cursor mismatch')
        return {**result,'format':'incremental-v1'}


def main():
    parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command',required=True)
    put=sub.add_parser('save');put.add_argument('--state-dir',required=True);put.add_argument('--recipient-file',required=True)
    get=sub.add_parser('restore');get.add_argument('--destination',required=True);get.add_argument('--identity-file',required=True)
    for child in (put,get):child.add_argument('--remote',required=True)
    args=parser.parse_args();os.umask(0o077)
    if not os.environ.get('RCLONE_CONFIG'):raise ValueError('explicit private upload configuration required')
    if args.command=='save':
        fd=os.open(Path(args.state_dir)/'.evidence-uploader.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);publish(args.state_dir,args.remote,args.recipient_file)
    else:fetch_restore(args.remote,args.identity_file,args.destination)
    print('Private incremental evidence operation complete; identities and account details withheld')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Incremental evidence operation rejected; no deletion or public publication performed') from None
