#!/usr/bin/env python3
"""Trusted-host, opt-in GitHub-hosted harmless worker allocator.

Does not execute samples or accept caller-selected workflows/refs/origins/tokens.
Dispatch ambiguity is durable and never retried automatically. PAT/master key
belong only to this trusted process; neither is given to ARTEX or emulator.
Not installed or enabled by default; requires reviewed private policy and matching
Actions worker-derivation secret before use. Unverified implementation.
"""
import argparse
import base64
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import signal
import threading
import time

from broker import GitHub,Rejected,DispatchUncertain,read_secret
from evidence_store import EvidenceStore
from quarantine import opaque
from trusted_services import Lease
from allocation_runs import recent

WORKFLOW='lab-allocated-android.yml'


def worker_token(master,sid):
    opaque(sid)
    if not isinstance(master,str) or len(master)<48: raise ValueError('independent worker derivation key required')
    raw=hmac.new(master.encode(),('artex-harmless-worker-v1:'+sid).encode(),hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def policy_file(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_mode&0o077: raise ValueError('private scheduler policy required')
    policy=json.loads(path.read_text())
    if set(policy)!={'version','enabled','repository','ref','expected_sha','profile','worker_ttl_seconds'}:
        raise ValueError('invalid scheduler policy')
    if policy['version']!=1 or policy['enabled'] is not True or policy['profile']!='android-fixture':
        raise ValueError('harmless scheduler is not enabled')
    if not isinstance(policy['repository'],str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',policy['repository']):
        raise ValueError('fixed repository required')
    if not isinstance(policy['ref'],str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}',policy['ref']) or '..' in policy['ref']:
        raise ValueError('fixed dispatch branch or tag required')
    if not isinstance(policy['expected_sha'],str) or not re.fullmatch(r'[0-9a-f]{40}',policy['expected_sha']):
        raise ValueError('reviewed immutable source identity required')
    if type(policy['worker_ttl_seconds']) is not int or not 300<=policy['worker_ttl_seconds']<=21600:
        raise ValueError('worker credential expiry policy')
    return policy


class Allocator:
    def __init__(self,store,github,master,expected_sha,ttl=21600):
        self.store,self.github,self.master,self.ttl=store,github,master,ttl
        self.expected_sha=expected_sha
        with store.lock,store.db:
            store.db.execute('''CREATE TABLE IF NOT EXISTS allocations(
 session TEXT PRIMARY KEY,state TEXT NOT NULL,run_id INTEGER,created INTEGER NOT NULL,
 updated INTEGER NOT NULL,remote_status TEXT,conclusion TEXT)''')
            columns={row[1] for row in store.db.execute('PRAGMA table_info(allocations)')}
            if 'cancel_state' not in columns:
                store.db.execute("ALTER TABLE allocations ADD COLUMN cancel_state TEXT NOT NULL DEFAULT 'none'")
            store.db.execute("UPDATE allocations SET cancel_state='uncertain' WHERE cancel_state='requesting'")
            store.db.execute("UPDATE allocations SET state='uncertain' WHERE state='dispatching'")

    def reserve(self,sid):
        opaque(sid);store=self.store
        with store.lock,store.db:
            session=store.session(sid)
            if session['profile']!='android-fixture' or session['sample_id'] is not None or session['state']!='requested':
                raise ValueError('only unallocated harmless fixture sessions may dispatch')
            existing=store.db.execute('SELECT state,run_id FROM allocations WHERE session=?',(sid,)).fetchone()
            if existing: return {'state':existing[0],'run_id':existing[1],'created':False}
            now=int(time.time());token=worker_token(self.master,sid)
            store.db.execute('INSERT INTO allocations(session,state,run_id,created,updated,remote_status,conclusion) VALUES (?,?,NULL,?,?,NULL,NULL)',(sid,'dispatching',now,now))
            store.db.execute('INSERT INTO worker_keys VALUES (?,?,?,0)',(sid,hashlib.sha256(token.encode()).hexdigest(),now+self.ttl))
            store._event(sid,'allocation.reserved',{'profile':'android-fixture','workflow':WORKFLOW,'unknown_file_execution':False})
        state='dispatched'
        try:
            status,_=self.github._request('POST','/actions/workflows/'+WORKFLOW+'/dispatches',
                {'ref':self.github.ref,'inputs':{'session_id':sid,'confirm_harmless_fixture':'true','expected_sha':self.expected_sha}})
            if status!=204: state='uncertain'
        except Rejected: state='rejected'
        except Exception: state='uncertain'
        with store.lock,store.db:
            store.db.execute('UPDATE allocations SET state=?,updated=? WHERE session=?',(state,int(time.time()),sid))
            if state=='rejected': store.db.execute('UPDATE worker_keys SET revoked=1 WHERE session=?',(sid,))
            store._event(sid,'allocation.'+state,{'automatic_retry':False})
        return {'state':state,'run_id':None,'created':True}

    def reconcile(self,sid,runs=None):
        opaque(sid);store=self.store
        with store.lock:
            row=store.db.execute('SELECT state,run_id FROM allocations WHERE session=?',(sid,)).fetchone()
        if not row: raise ValueError('allocation unavailable')
        if row[0]=='rejected': return {'state':'rejected','run_id':row[1]}
        # The workflow gates execution on the reviewed expected source SHA.
        # Match full run identity, workflow, owner and exact head SHA instead.
        if runs is None:runs=recent(self.github,WORKFLOW)
        matches=[run for run in runs if isinstance(run,dict)
            and run.get('display_title')=='Allocated harmless Android '+sid
            and run.get('head_sha')==self.expected_sha and run.get('event')=='workflow_dispatch'
            and run.get('path')=='.github/workflows/'+WORKFLOW
            and isinstance(run.get('actor'),dict)
            and run['actor'].get('login','').lower()==self.github.repository.split('/')[0].lower()]
        if len(matches)>1: raise ValueError('duplicate remote allocation requires operator reconciliation')
        if not matches:
            with store.lock,store.db:store.db.execute('UPDATE allocations SET updated=? WHERE session=?',(int(time.time()),sid))
            return {'state':row[0],'run_id':row[1],'remote_run_visible':False}
        run=matches[0];run_id=run.get('id')
        if type(run_id) is not int or run_id<=0: raise ValueError('invalid remote allocation identity')
        if row[1] and row[1]!=run_id: raise ValueError('remote allocation identity changed')
        with store.lock:
            current=store.session(sid)
            cancel_state=store.db.execute('SELECT cancel_state FROM allocations WHERE session=?',(sid,)).fetchone()[0]
        if current['state'] in ('cancelled','failed','lost') and run.get('status')!='completed' and cancel_state=='none':
            with store.lock,store.db:
                store.db.execute("UPDATE allocations SET cancel_state='requesting' WHERE session=? AND cancel_state='none'",(sid,))
            cancellation='accepted'
            try:self.github.cancel(run_id)
            except Rejected:cancellation='rejected'
            except Exception:cancellation='uncertain'
            with store.lock,store.db:
                store.db.execute('UPDATE allocations SET cancel_state=? WHERE session=?',(cancellation,sid))
                store._event(sid,'allocation.cancel_'+cancellation,{'automatic_retry':False,'cleanup_confirmed':False})
        remote=run.get('status');conclusion=run.get('conclusion')
        allowed_status={'requested','waiting','pending','queued','in_progress','completed'}
        allowed_conclusions={None,'success','failure','cancelled','timed_out','action_required','neutral','skipped','startup_failure','stale'}
        if remote not in allowed_status or conclusion not in allowed_conclusions: raise ValueError('unknown remote lifecycle')
        with store.lock,store.db:
            store.db.execute('UPDATE allocations SET state=?,run_id=?,updated=?,remote_status=?,conclusion=? WHERE session=?',
                ('completed' if remote=='completed' else 'running',run_id,int(time.time()),remote,conclusion,sid))
            if remote=='completed':
                store.db.execute('UPDATE worker_keys SET revoked=1 WHERE session=?',(sid,))
                current=store.session(sid)
                if current['state'] not in ('finished','cancelled','failed','lost'):
                    store.db.execute("UPDATE sessions SET state='lost',revision=revision+1,updated=? WHERE id=?",(int(time.time()),sid))
                    store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE session=? AND state='running'",(int(time.time()),sid))
                    store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(int(time.time()),sid))
                    store._event(sid,'allocation.worker_exited',{'conclusion':conclusion,'cleanup_confirmed':False})
        return {'state':'completed' if remote=='completed' else 'running','run_id':run_id,'remote_status':remote,'conclusion':conclusion}

    def tick(self):
        with self.store.lock:
            requested=self.store.db.execute("SELECT id FROM sessions WHERE profile='android-fixture' AND state='requested' AND id NOT IN (SELECT session FROM allocations) ORDER BY created LIMIT 32").fetchall()
            existing=self.store.db.execute("SELECT session FROM allocations WHERE state IN ('dispatched','uncertain','running') ORDER BY updated LIMIT 32").fetchall()
        for (sid,) in requested: self.reserve(sid)
        runs=recent(self.github,WORKFLOW) if existing else []
        for (sid,) in existing:
            try: self.reconcile(sid,runs=runs)
            except Exception: print('Allocation reconciliation deferred; no redispatch',flush=True)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--policy',required=True)
    parser.add_argument('--state-dir',required=True);parser.add_argument('--pat-file',required=True)
    parser.add_argument('--worker-master-file',required=True);args=parser.parse_args();os.umask(0o077)
    policy=policy_file(args.policy)
    root=Path(args.state_dir)
    if not root.is_absolute() or any(p.is_symlink() for p in (root,*root.parents)) or root.stat().st_mode&0o077:
        raise ValueError('private existing analysis state required')
    lock=os.open(root/'.allocator-lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    store=EvidenceStore(root/'evidence')
    github=GitHub(policy['repository'],policy['ref'],read_secret(args.pat_file))
    allocator=Allocator(store,github,read_secret(args.worker_master_file),policy['expected_sha'],policy['worker_ttl_seconds'])
    lease=Lease(store,'allocator',['android-fixture']).start()
    stop=threading.Event()
    for signum in (signal.SIGTERM,signal.SIGINT):signal.signal(signum,lambda *_:stop.set())
    try:
        while not stop.is_set():
            try:allocator.tick()
            except Exception:print('Trusted allocator unavailable; no retry of uncertain dispatch',flush=True)
            stop.wait(15)
    finally:lease.close();store.db.close();os.close(lock)

if __name__=='__main__':main()
