#!/usr/bin/env python3
"""Opt-in separate GitHub-hosted static-tool allocation. BUILD ONLY.

Never executes a sample or exposes PAT to controller/caller/worker containers.
Uses a fixed reviewed workflow/ref/source/image policy. No redispatch after an
uncertain response and no automatic promotion of executable/dynamic profiles.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import threading
import time

from broker import GitHub,Rejected,read_secret
from evidence_store import EvidenceStore
from static_tool_jobs import ToolJobs
from tool_worker_protocol import token
from trusted_services import Lease
from allocation_runs import recent

WORKFLOW='lab-allocated-static.yml'
IMAGE=re.compile(r'ghcr\.io/[a-z0-9_.-]+/[a-z0-9_./-]+@sha256:[0-9a-f]{64}')


def policy_file(path):
    path=Path(path)
    if path.is_symlink() or path.stat().st_mode&0o077:raise ValueError('private static allocator policy required')
    value=json.loads(path.read_text())
    if set(value)!={'version','enabled','repository','ref','expected_sha','image_ref','worker_ttl_seconds'}:
        raise ValueError('exact static allocator policy required')
    if value['version']!=1 or value['enabled'] is not True:raise ValueError('static allocation is disabled')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',value['repository']):raise ValueError('fixed selected repository required')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}',value['ref']) or '..' in value['ref']:raise ValueError('fixed branch/tag required')
    if not re.fullmatch('[0-9a-f]{40}',value['expected_sha']) or not IMAGE.fullmatch(value['image_ref']):raise ValueError('reviewed immutable source and image identities required')
    if type(value['worker_ttl_seconds']) is not int or not 300<=value['worker_ttl_seconds']<=21600:raise ValueError('worker credential expiry policy')
    return value

class StaticAllocator:
    def __init__(self,store,github,master,policy):
        self.store,self.github,self.master,self.policy=store,github,master,policy
        self.jobs=ToolJobs(store)
        with store.lock,store.db:
            store.db.executescript('''CREATE TABLE IF NOT EXISTS tool_allocations(
 job TEXT PRIMARY KEY,state TEXT NOT NULL,run_id INTEGER,image_ref TEXT NOT NULL,created INTEGER NOT NULL,
 updated INTEGER NOT NULL,cancel_state TEXT NOT NULL DEFAULT 'none');
CREATE TABLE IF NOT EXISTS tool_worker_keys(job TEXT PRIMARY KEY,digest TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);''')
            store.db.execute("UPDATE tool_allocations SET state='uncertain' WHERE state='dispatching'")
            store.db.execute("UPDATE tool_allocations SET cancel_state='uncertain' WHERE cancel_state='requesting'")

    def reserve(self,job_id):
        store=self.store
        with store.lock,store.db:
            row=store.db.execute('SELECT state,run_id FROM tool_allocations WHERE job=?',(job_id,)).fetchone()
            if row:return {'state':row[0],'run_id':row[1]}
            job=store.db.execute('SELECT session,state FROM static_tool_jobs WHERE id=?',(job_id,)).fetchone()
            if not job or job[1]!='queued':raise ValueError('unallocated queued static job required')
            session=store.session(job[0])
            if session['profile']!='static' or session['state'] in ('cancelled','lost'):raise ValueError('static allocation unavailable')
            now=int(time.time());credential=token(self.master,job_id)
            changed=store.db.execute("UPDATE static_tool_jobs SET state='allocated',updated=? WHERE id=? AND state='queued'",(now,job_id)).rowcount
            if changed!=1:raise ValueError('static allocation claim conflict')
            store.db.execute("INSERT INTO static_tool_claims VALUES (?,'remote',?)",(job_id,now))
            store.db.execute('INSERT INTO tool_allocations(job,state,image_ref,created,updated) VALUES (?,?,?,?,?)',
                (job_id,'dispatching',self.policy['image_ref'],now,now))
            store.db.execute('INSERT INTO tool_worker_keys VALUES (?,?,?,0)',
                (job_id,hashlib.sha256(credential.encode()).hexdigest(),now+self.policy['worker_ttl_seconds']))
            store._event(session['session_id'],'tool.allocation_reserved',{'job_id':job_id,'workflow':WORKFLOW,'sample_execution':False})
        state='dispatched'
        try:
            status,_=self.github._request('POST','/actions/workflows/'+WORKFLOW+'/dispatches',{'ref':self.github.ref,
                'inputs':{'job_id':job_id,'expected_sha':self.policy['expected_sha'],'image_ref':self.policy['image_ref'],'confirm_static_only':'true'}})
            if status!=204:state='uncertain'
        except Rejected:state='rejected'
        except Exception:state='uncertain'
        with store.lock,store.db:
            store.db.execute('UPDATE tool_allocations SET state=?,updated=? WHERE job=?',(state,int(time.time()),job_id))
            if state=='rejected':
                store.db.execute('UPDATE tool_worker_keys SET revoked=1 WHERE job=?',(job_id,))
                store.db.execute("UPDATE static_tool_jobs SET state='failed',error='worker_unavailable',updated=? WHERE id=?",(int(time.time()),job_id))
            store._event(session['session_id'],'tool.allocation_'+state,{'job_id':job_id,'automatic_retry':False})
        return {'state':state,'run_id':None}

    def reconcile(self,job_id,runs=None):
        store=self.store
        with store.lock:
            allocation=store.db.execute('SELECT state,run_id,cancel_state FROM tool_allocations WHERE job=?',(job_id,)).fetchone()
            job=store.db.execute('SELECT session,state FROM static_tool_jobs WHERE id=?',(job_id,)).fetchone()
        if not allocation or not job:raise ValueError('static allocation unavailable')
        if runs is None:runs=recent(self.github,WORKFLOW)
        matches=[run for run in runs if isinstance(run,dict)
            and run.get('display_title')=='Allocated private static '+job_id
            and run.get('head_sha')==self.policy['expected_sha'] and run.get('event')=='workflow_dispatch'
            and run.get('path')=='.github/workflows/'+WORKFLOW and isinstance(run.get('actor'),dict)
            and run['actor'].get('login','').lower()==self.github.repository.split('/')[0].lower()]
        if len(matches)>1:raise ValueError('duplicate static runs require explicit reconciliation')
        if not matches:
            with store.lock,store.db:store.db.execute('UPDATE tool_allocations SET updated=? WHERE job=?',(int(time.time()),job_id))
            return {'state':allocation[0],'run_id':allocation[1],'remote_run_visible':False}
        run=matches[0];run_id=run.get('id')
        if type(run_id) is not int or run_id<1 or (allocation[1] and allocation[1]!=run_id):raise ValueError('static remote run identity conflict')
        session=store.session(job[0]);remote=run.get('status')
        if job[1] in ('cancelled','cancel_requested') or session['state'] in ('cancelled','lost'):
            if remote!='completed' and allocation[2]=='none':
                with store.lock,store.db:store.db.execute("UPDATE tool_allocations SET cancel_state='requesting' WHERE job=? AND cancel_state='none'",(job_id,))
                cancel_state='accepted'
                try:self.github.cancel(run_id)
                except Rejected:cancel_state='rejected'
                except Exception:cancel_state='uncertain'
                with store.lock,store.db:
                    store.db.execute('UPDATE tool_allocations SET cancel_state=? WHERE job=?',(cancel_state,job_id))
                    store._event(job[0],'tool.remote_cancel_'+cancel_state,{'job_id':job_id,'automatic_retry':False,'cleanup_confirmed':False})
        state='completed' if remote=='completed' else 'running'
        if remote not in ('requested','waiting','pending','queued','in_progress','completed'):raise ValueError('unknown remote static lifecycle')
        with store.lock,store.db:
            store.db.execute('UPDATE tool_allocations SET state=?,run_id=?,updated=? WHERE job=?',(state,run_id,int(time.time()),job_id))
            if state=='completed':
                store.db.execute('UPDATE tool_worker_keys SET revoked=1 WHERE job=?',(job_id,))
                current=self.jobs.get(job[0],job_id)
                if current['state'] not in ('succeeded','failed','cancelled'):
                    desired='cancelled' if current['state']=='cancel_requested' else 'ambiguous'
                    store.db.execute('UPDATE static_tool_jobs SET state=?,updated=?,error=? WHERE id=?',(desired,int(time.time()),'worker_failed',job_id))
                    store._event(job[0],'tool.remote_exited',{'job_id':job_id,'state':desired,'report_received':False,'cleanup_confirmed':False})
        return {'state':state,'run_id':run_id}

    def expire_keys(self):
        now=int(time.time())
        with self.store.lock,self.store.db:
            rows=self.store.db.execute('SELECT j.id,j.session,j.state FROM tool_worker_keys k JOIN static_tool_jobs j ON j.id=k.job WHERE k.expires<=? AND k.revoked=0',(now,)).fetchall()
            self.store.db.execute('UPDATE tool_worker_keys SET revoked=1 WHERE expires<=?',(now,))
            for job_id,sid,state in rows:
                if state in ('allocated','running'):
                    self.store.db.execute("UPDATE static_tool_jobs SET state='ambiguous',updated=? WHERE id=?",(now,job_id))
                    self.store._event(sid,'tool.worker_authority_expired',{'job_id':job_id,'state':'ambiguous','automatic_replay':False,'cleanup_confirmed':False})

    def tick(self):
        self.expire_keys()
        self.jobs.reconcile()
        with self.store.lock:
            queued=self.store.db.execute("SELECT id FROM static_tool_jobs WHERE state='queued' AND id NOT IN (SELECT job FROM tool_allocations) ORDER BY created LIMIT 32").fetchall()
            existing=self.store.db.execute("SELECT job FROM tool_allocations WHERE state IN ('dispatched','uncertain','running') ORDER BY updated LIMIT 32").fetchall()
        for (job_id,) in queued:
            try:self.reserve(job_id)
            except Exception:print('Static reservation deferred; no uncertain redispatch',flush=True)
        runs=recent(self.github,WORKFLOW) if existing else []
        for (job_id,) in existing:
            try:self.reconcile(job_id,runs=runs)
            except Exception:print('Static allocation reconciliation deferred',flush=True)


def main():
    parser=argparse.ArgumentParser()
    for name in ('state-dir','policy','pat-file','worker-master-file'):parser.add_argument('--'+name,required=True)
    args=parser.parse_args();os.umask(0o077);policy=policy_file(args.policy);root=Path(args.state_dir)
    if not root.is_absolute() or any(p.is_symlink() for p in (root,*root.parents)) or root.stat().st_mode&0o077:raise ValueError('private state root required')
    fd=os.open(root/'.static-allocator-lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    # Keep the original O_NOFOLLOW descriptor/inode through the whole process.
    # Reopening a path after a close would create a needless symlink/lock race.
    with os.fdopen(fd,'wb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        store=EvidenceStore(root/'evidence');github=GitHub(policy['repository'],policy['ref'],read_secret(args.pat_file))
        allocator=StaticAllocator(store,github,read_secret(args.worker_master_file),policy)
        stop=threading.Event()
        for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda *_:stop.set())
        try:
            with Lease(store,'static-allocator',['remote-static-toolbox']):
                while not stop.is_set():
                    try:allocator.tick()
                    except Exception:print('Static allocator lifecycle deferred; no uncertain redispatch',flush=True)
                    stop.wait(15)
        finally:store.db.close()

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Static allocator unavailable; no workflow redispatch or native fallback attempted') from None
