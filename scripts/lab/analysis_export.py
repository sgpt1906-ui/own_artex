#!/usr/bin/env python3
"""Trusted-owner encrypted session delivery, not a caller/guest HTTP tool.

Exports only one session's indexed evidence and bounded structured records.
No database, worker credentials, host policy, PAT, Drive config or other session
is copied. Submitted payload export is deliberately unsupported. Recipient
configuration and destination stay on the trusted host. BUILD ONLY / UNVERIFIED.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile

from evidence_checkpoint import command
from evidence_store import EvidenceStore
from quarantine import opaque

MAX_EXPORT=2*1024**3
MAX_EVENTS=100000


def private_state(path):
    path=Path(path)
    if not path.is_absolute() or any(item.is_symlink() for item in (path,*path.parents)):
        raise ValueError('fixed absolute private state required')
    info=path.stat()
    if not path.is_dir() or info.st_uid!=os.getuid() or info.st_mode&0o077:
        raise ValueError('private owned state required')
    return path


def recipient(path):
    import stat
    path=Path(path)
    if not path.is_absolute() or any(item.is_symlink() for item in (path,*path.parents)):
        raise ValueError('fixed absolute recipient configuration required')
    private_state(path.parent)
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError('private recipient configuration required')
        raw=source.read(257)
    if len(raw)>256:raise ValueError('single bounded public age recipient required')
    value=raw.decode('ascii').strip()
    if not value.startswith('age1') or any(character.isspace() for character in value):
        raise ValueError('single public age recipient required')
    return value


def digest(path):
    result=hashlib.sha256()
    with path.open('rb') as source:
        for raw in iter(lambda:source.read(1024**2),b''):result.update(raw)
    return result.hexdigest()


def export(state,sid,recipient_file,destination):
    state=private_state(state);opaque(sid);public=recipient(recipient_file);destination=Path(destination)
    if not destination.is_absolute() or destination.suffix!='.age' or destination.exists() or any(item.is_symlink() for item in (destination,*destination.parents)):
        raise ValueError('fresh absolute encrypted destination required')
    parent=private_state(destination.parent)
    store=EvidenceStore(state/'evidence');published=False
    try:
        # Freeze only small metadata while holding the journal lock. Immutable
        # blob identity/hash is verified while copying, outside the lock.
        with store.lock,store.db:
            store.db.execute('BEGIN DEFERRED')
            session=store.session(sid)
            metadata_bytes=0
            for (length,) in store.db.execute('SELECT length(CAST(body AS BLOB)) FROM events WHERE session=? ORDER BY seq LIMIT ?', (sid,MAX_EVENTS+1)):
                if type(length) is not int or length<0:raise ValueError('invalid session event metadata')
                metadata_bytes+=length+1024
                if metadata_bytes>32*1024**2:raise ValueError('session metadata export capacity')
            events=store.db.execute('SELECT seq,kind,body,created FROM events WHERE session=? ORDER BY seq LIMIT ?',
                                    (sid,MAX_EVENTS+1)).fetchall()
            if len(events)>MAX_EVENTS:raise ValueError('session event export capacity')
            rows=store.db.execute('SELECT id,kind,sha256,length,created FROM blobs WHERE session=? ORDER BY id LIMIT 10001',(sid,)).fetchall()
            if len(rows)>10000:raise ValueError('session evidence export capacity')
            tables={row[0] for row in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'analysis_findings' in tables:
                for (length,) in store.db.execute('SELECT length(CAST(body AS BLOB)) FROM analysis_findings WHERE session=? ORDER BY id LIMIT 10001',(sid,)):
                    if type(length) is not int or length<0:raise ValueError('invalid finding metadata')
                    metadata_bytes+=length+1024
                    if metadata_bytes>32*1024**2:raise ValueError('session metadata export capacity')
            findings=store.db.execute('SELECT id,digest,body,created FROM analysis_findings WHERE session=? ORDER BY id LIMIT 10001',(sid,)).fetchall() if 'analysis_findings' in tables else []
            reports=store.db.execute('SELECT id,digest,blob,created FROM analysis_reports WHERE session=? ORDER BY id LIMIT 10001',(sid,)).fetchall() if 'analysis_reports' in tables else []
            if len(findings)>10000 or len(reports)>10000:raise ValueError('session report export capacity')
            for (length,) in store.db.execute('SELECT length(CAST(params AS BLOB))+coalesce(length(CAST(result AS BLOB)),0) FROM operations WHERE session=? ORDER BY id LIMIT 10001',(sid,)):
                if type(length) is not int or length<0:raise ValueError('invalid operation metadata')
                metadata_bytes+=length+1024
                if metadata_bytes>32*1024**2:raise ValueError('session metadata export capacity')
            operations=store.db.execute('SELECT id,digest,method,params,state,result,created,updated FROM operations WHERE session=? ORDER BY id LIMIT 10001',(sid,)).fetchall()
            if len(operations)>10000:raise ValueError('session operation export capacity')
            durability=store.durability()
        if any(type(row[3]) is not int or row[3]<0 for row in rows):raise ValueError('invalid indexed evidence size')
        total=sum(row[3] for row in rows)
        if total>MAX_EXPORT:
            raise ValueError('session export byte capacity')
        if shutil.disk_usage(state).free<3*total+256*1024**2 or shutil.disk_usage(parent).free<total+128*1024**2:
            raise ValueError('private session export disk reserve')
        with tempfile.TemporaryDirectory(prefix='.session-export-',dir=state) as temporary:
            root=Path(temporary);files=root/'evidence';files.mkdir(mode=0o700)
            objects=[]
            for identity,kind,sha,length,created in rows:
                opaque(identity);metadata,source=store.blob(sid,identity)
                target=files/identity;hash_value=hashlib.sha256();copied=0
                fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,'rb') as incoming,target.open('xb') as output:
                    import stat
                    if not stat.S_ISREG(os.fstat(incoming.fileno()).st_mode):raise ValueError('regular immutable evidence required')
                    for raw in iter(lambda:incoming.read(1024**2),b''):
                        copied+=len(raw)
                        if copied>length:raise ValueError('indexed evidence changed during export')
                        hash_value.update(raw);output.write(raw)
                target.chmod(0o600)
                if copied!=length or hash_value.hexdigest()!=sha or metadata['sha256']!=sha:
                    raise ValueError('session export evidence integrity mismatch')
                objects.append({'path':'evidence/'+identity,'blob_id':identity,'kind':kind,'sha256':sha,'length':length,'created_at':created})
            value={'schema_version':1,'session':session,'event_cursor':events[-1][0] if events else 0,
                   'events':[{'sequence':seq,'kind':kind,'body':json.loads(body),'created_at':created} for seq,kind,body,created in events],
                   'findings':[{'finding_id':identity,'sha256':sha,'body':json.loads(body),'created_at':created} for identity,sha,body,created in findings],
                   'reports':[{'report_id':identity,'sha256':sha,'blob_id':blob,'created_at':created} for identity,sha,blob,created in reports],
                   'operations':[{'operation_id':identity,'sha256':sha,'method':method,'params':json.loads(params),'state':state,
                                  'result':json.loads(result) if result is not None else None,'created_at':created,'updated_at':updated}
                                 for identity,sha,method,params,state,result,created,updated in operations],
                   'objects':objects,'durability_at_export':durability,
                   'scope':{'submitted_payload_included':False,'other_sessions_included':False,'infrastructure_configuration_copied':False,
                            'sample_execution_implied':False,'full_analysis_complete':False,'writer_authenticated':False,
                            'untrusted_evidence':True,'consistent_database_snapshot':True}}
            raw=json.dumps(value,sort_keys=True,allow_nan=False).encode()
            if len(raw)>64*1024**2:raise ValueError('private export manifest capacity')
            manifest=root/'manifest.json';manifest.write_bytes(raw);manifest.chmod(0o600)
            archive=root/'session.tar'
            with tarfile.open(archive,'w') as output:
                output.add(manifest,arcname='manifest.json',recursive=False)
                for item in objects:output.add(root/item['path'],arcname=item['path'],recursive=False)
            encrypted=root/'session.tar.age'
            command(['age','-r',public,'-o',str(encrypted),str(archive)],timeout=600)
            # Exclusive creation prevents destination replacement, including a
            # racing symlink. No ciphertext path or recipient is printed.
            with tempfile.TemporaryDirectory(prefix='.encrypted-delivery-',dir=parent) as delivery:
                staged=Path(delivery)/'session.age'
                with staged.open('xb') as output,encrypted.open('rb') as incoming:
                    shutil.copyfileobj(incoming,output,1024**2);output.flush();os.fsync(output.fileno())
                staged.chmod(0o600);identity=digest(staged);cipher_length=staged.stat().st_size
                os.link(staged,destination,follow_symlinks=False);published=True
                directory_fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY)
                try:os.fsync(directory_fd)
                finally:os.close(directory_fd)
            return {'encrypted':True,'sha256':identity,'length':cipher_length,'evidence_objects':len(objects),
                    'submitted_payload_included':False,'remote_delivery_implied':False,'full_analysis_complete':False}
    except BaseException:
        if published:destination.unlink(missing_ok=True)
        raise
    finally:store.db.close()


def main():
    parser=argparse.ArgumentParser()
    for name in ('state-dir','session-id','recipient-file','destination'):parser.add_argument('--'+name,required=True)
    args=parser.parse_args();os.umask(0o077)
    export(args.state_dir,args.session_id,args.recipient_file,args.destination)
    print('Private encrypted session export written; no submitted payload or infrastructure configuration copied; evidence remains private and untrusted')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Private session export rejected; no plaintext delivery or remote publication performed') from None
