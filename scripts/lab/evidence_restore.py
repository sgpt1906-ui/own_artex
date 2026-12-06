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
from guest_protocol import decode
from evidence_store import STATES,MAX_RECORD


def validate_core(db,max_objects):
    """SQLite page integrity alone does not validate typed journal contents.

    Reject malformed text, identities, references and executable schema objects
    before installing any state. This is not writer authentication/antirollback.
    """
    db.execute('PRAGMA trusted_schema=OFF')
    if db.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view') LIMIT 1").fetchone():
        raise ValueError('unsupported restored executable schema')
    tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if 'plan_static_assessment' in tables:
        if 'analysis_plans' not in tables or db.execute('SELECT count(*) FROM plan_static_assessment').fetchone()[0]>max_objects:
            raise ValueError('restored assessment policy capacity or parent unavailable')
        from static_assessment import POLICY
        for plan_id,policy,created in db.execute('SELECT plan,policy,created FROM plan_static_assessment'):
            opaque(plan_id)
            parent=db.execute('SELECT profile FROM analysis_plans WHERE id=?',(plan_id,)).fetchone()
            if parent!=('static',) or policy!=POLICY or type(created) is not int or created<0:
                raise ValueError('restored assessment policy unavailable')
    if 'plan_dynamic_baseline' in tables:
        if 'analysis_plans' not in tables or db.execute('SELECT count(*) FROM plan_dynamic_baseline').fetchone()[0]>max_objects:
            raise ValueError('restored static prerequisite capacity')
        from analysis_plans import derived
        for plan_id,baseline_id,created in db.execute('SELECT plan,static_plan,created FROM plan_dynamic_baseline'):
            opaque(plan_id);opaque(baseline_id)
            parent=db.execute('SELECT profile,sample FROM analysis_plans WHERE id=?',(plan_id,)).fetchone()
            baseline=db.execute('SELECT profile,sample FROM analysis_plans WHERE id=?',(baseline_id,)).fetchone()
            if (not parent or parent[0] not in ('android-offline','android-network','windows-host')
                    or baseline_id!=derived(plan_id,'static-baseline') or type(created) is not int or created<0
                    or (baseline and baseline!=('static',parent[1]))):
                raise ValueError('restored static prerequisite identity mismatch')
    for table in ('dynamic_allocations','dynamic_worker_keys'):
        if table not in tables:continue
        if db.execute('SELECT count(*) FROM '+table).fetchone()[0]>max_objects:
            raise ValueError('restored dynamic allocation capacity')
        if db.execute('SELECT 1 FROM '+table+' WHERE session IS NULL OR session NOT IN (SELECT id FROM sessions) LIMIT 1').fetchone():
            raise ValueError('orphaned restored dynamic allocation')
    if 'dynamic_allocations' in tables:
        for sid,profile,state,run_id,created,updated,cancel_state in db.execute('SELECT session,profile,state,run_id,created,updated,cancel_state FROM dynamic_allocations'):
            opaque(sid)
            parent=db.execute('SELECT profile FROM sessions WHERE id=?',(sid,)).fetchone()
            if (profile not in ('android-offline','android-network','windows-host') or parent!=(profile,)
                    or state not in ('dispatching','dispatched','uncertain','running','completed','rejected','restored_blocked')
                    or cancel_state not in ('none','requesting','accepted','rejected','uncertain')
                    or (run_id is not None and (type(run_id) is not int or run_id<1))
                    or any(type(value) is not int or value<0 for value in (created,updated))):
                raise ValueError('invalid restored dynamic allocation')
    if 'session_requests' in tables:
        if db.execute('SELECT count(*) FROM session_requests').fetchone()[0]>max_objects:
            raise ValueError('restored reservation object capacity')
        import uuid
        for request_id,digest,sid,created in db.execute('SELECT id,digest,session,created FROM session_requests'):
            opaque(request_id);opaque(sid)
            if type(created) is not int or created<0:raise ValueError('invalid restored session request timestamp')
            expected=str(uuid.UUID(bytes=hashlib.sha256(('manual-session:'+request_id).encode()).digest()[:16],version=4))
            row=db.execute('SELECT task_id,profile,sample_id FROM sessions WHERE id=?',(sid,)).fetchone()
            if sid!=expected or not row:raise ValueError('invalid restored session request identity')
            from evidence_store import encoded
            actual=hashlib.sha256(encoded({'task_id':row[0],'profile':row[1],'sample_id':row[2]})).hexdigest()
            if actual!=digest:raise ValueError('restored reservation body conflict')
    for table in ('sessions','events','operations','batches','worker_keys','blobs'):
        if db.execute('SELECT count(*) FROM '+table).fetchone()[0]>max_objects:
            raise ValueError('restored journal object capacity')
    for sid,task,sample,profile,state,created,updated,revision in db.execute('SELECT * FROM sessions'):
        opaque(sid);opaque(task)
        if sample is not None:opaque(sample)
        if profile not in ('static','android-fixture','windows-fixture','android-offline','android-network','windows-host') or state not in STATES:
            raise ValueError('invalid restored session state')
        if any(type(value) is not int or value<0 for value in (created,updated,revision)):
            raise ValueError('invalid restored session counters')
    for table in ('operations','batches','worker_keys','blobs'):
        if db.execute('SELECT 1 FROM '+table+' WHERE session NOT IN (SELECT id FROM sessions) OR session IS NULL LIMIT 1').fetchone():
            raise ValueError('orphaned restored journal reference')
    for seq,sid,kind,body,created in db.execute('SELECT * FROM events'):
        opaque(sid)
        if sid!='00000000-0000-4000-8000-000000000000' and not db.execute('SELECT 1 FROM sessions WHERE id=?',(sid,)).fetchone():
            raise ValueError('orphaned restored event')
        if type(seq) is not int or seq<1 or not isinstance(kind,str) or not kind or len(kind)>256 or type(created) is not int or created<0:
            raise ValueError('invalid restored event')
        decode(body,MAX_RECORD)
    for identity,sid,digest,method,params,state,result,created,updated in db.execute('SELECT * FROM operations'):
        opaque(identity)
        if not isinstance(method,str) or not method or len(method)>256 or state not in ('queued','running','succeeded','failed','ambiguous','cancelled'):
            raise ValueError('invalid restored operation')
        decode(params,MAX_RECORD)
        if result is not None:decode(result,MAX_RECORD)
        if any(type(value) is not int or value<0 for value in (created,updated)):
            raise ValueError('invalid restored operation counters')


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


def restore(archive_path,destination,max_bytes=10*1024**3,max_objects=200000,expected_sequence=None):
    if expected_sequence is not None and (type(expected_sequence) is not int or expected_sequence<0):
        raise ValueError('expected restore cursor required')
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
                parts=PurePosixPath(member.name).parts
                limit=512*1024**2 if member.name=='index/evidence.sqlite3' or parts[-1]=='payload' else 32*1024**2
                if parts[-1]=='metadata.json':limit=65536
                if member.size>limit:raise ValueError('restore member capacity')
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
        if not isinstance(manifest,dict) or manifest.get('version')!=1 or not isinstance(manifest.get('blobs'),list) or len(manifest['blobs'])>100000 or type(manifest.get('sequence')) is not int or manifest['sequence']<0:
            raise ValueError('invalid checkpoint manifest')
        if expected_sequence is not None and manifest['sequence']!=expected_sequence:
            raise ValueError('restored locator cursor mismatch before state installation')
        dbpath=stage/'index/evidence.sqlite3'
        from contextlib import closing
        with closing(sqlite3.connect('file:'+str(dbpath)+'?mode=ro',uri=True)) as db:
            if db.execute('PRAGMA integrity_check').fetchone()!=('ok',): raise ValueError('invalid restored database')
            validate_core(db,max_objects)
            sequence=db.execute('SELECT coalesce(max(seq),0) FROM events').fetchone()[0]
            if sequence!=manifest['sequence']:raise ValueError('checkpoint manifest journal cursor mismatch')
            sample_ids=[row[0] for row in db.execute('SELECT DISTINCT sample_id FROM sessions WHERE sample_id IS NOT NULL')]
            rows=db.execute('SELECT id,sha256,length FROM blobs ORDER BY id LIMIT 100001').fetchall()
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
        for sample_id in sample_ids:samples.item(opaque(sample_id))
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
                tables={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if 'allocations' in tables:
                    # Restored credentials are revoked. Never silently provision
                    # a new worker for a prior in-flight dynamic allocation.
                    db.execute("UPDATE allocations SET state='restored_blocked' WHERE state NOT IN ('completed','rejected')")
                    db.execute("UPDATE sessions SET state='lost',revision=revision+1 WHERE state='requested' AND id IN (SELECT session FROM allocations WHERE state='restored_blocked')")
                db.execute("UPDATE sessions SET state='lost',revision=revision+1 WHERE state IN ('starting','ready','active','draining')")
                db.execute("UPDATE operations SET state='cancelled' WHERE state='queued' AND session IN (SELECT id FROM sessions WHERE state='lost')")
                if 'dynamic_worker_keys' in tables:db.execute('DELETE FROM dynamic_worker_keys')
                if 'dynamic_allocations' in tables:
                    db.execute("UPDATE dynamic_allocations SET state='restored_blocked' WHERE state NOT IN ('completed','rejected')")
                    db.execute("UPDATE sessions SET state='lost',revision=revision+1 WHERE id IN (SELECT session FROM dynamic_allocations WHERE state='restored_blocked') AND state NOT IN ('finished','failed','cancelled','lost')")
                    db.execute("UPDATE operations SET state='cancelled' WHERE state='queued' AND session IN (SELECT id FROM sessions WHERE state='lost')")
                if 'tool_worker_keys' in tables:
                    db.execute('DELETE FROM tool_worker_keys')
                if 'tool_allocations' in tables:
                    db.execute("UPDATE tool_allocations SET state='restored_blocked' WHERE state NOT IN ('completed','rejected')")
                if 'trusted_services' in tables:
                    db.execute('UPDATE trusted_services SET enabled=0')
                if 'static_tool_jobs' in tables:
                    db.execute("UPDATE static_tool_jobs SET state='ambiguous' WHERE state IN ('allocated','running','cancel_requested')")
                if 'analysis_plans' in tables:
                    db.execute("UPDATE analysis_plans SET state='blocked',revision=revision+1,reason='restored in-flight worker requires explicit reconciliation' WHERE state NOT IN ('finished','failed','cancelled','lost','blocked') AND session IN (SELECT id FROM sessions WHERE state='lost')")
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
