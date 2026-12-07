#!/usr/bin/env python3
"""Trusted hosted-runner allocator for explicitly admitted dynamic profiles.

PAT and profile masters stay in this host process. Durable dispatch intent is
written before the non-idempotent GitHub call; uncertain dispatch is reconciled,
never repeated. Worker jobs receive only their profile/session scoped token.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import threading
import time

from broker import GitHub,Rejected,read_secret
from dynamic_sessions import PROFILES,worker_token
from evidence_store import EvidenceStore
from quarantine import opaque
from trusted_services import Lease

WORKFLOWS={'android-offline':'lab-dynamic-android.yml','windows-host':'lab-dynamic-windows.yml'}


def policy_file(path):
    path=Path(path)
    if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('fixed private dynamic allocator policy required')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError('private owned dynamic allocator policy required')
        raw=source.read(8193)
    if len(raw)>8192:raise ValueError('bounded dynamic allocator policy required')
    value=json.loads(raw)
    if (not isinstance(value,dict) or set(value) not in ({'version','enabled','repository','ref','expected_sha','profiles','worker_ttl_seconds'}, {'version','enabled','repository','ref','expected_sha','profiles','worker_ttl_seconds','performance_parent_run_id'})
            or value['version']!=1 or value['enabled'] is not True
            or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',value['repository'])
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}',value['ref']) or '..' in value['ref']
            or not re.fullmatch('[0-9a-f]{40}',value['expected_sha'])
            or not isinstance(value['profiles'],list) or not value['profiles'] or len(set(value['profiles']))!=len(value['profiles'])
            or any(profile not in PROFILES for profile in value['profiles'])
            or type(value['worker_ttl_seconds']) is not int or not 300<=value['worker_ttl_seconds']<=21600):
        raise ValueError('exact reviewed dynamic allocator policy required')
    if 'performance_parent_run_id' in value and not re.fullmatch(r'[1-9][0-9]{0,19}',str(value['performance_parent_run_id'])):raise ValueError('performance parent run identity required')
    if 'android-network' in value['profiles'] and 'performance_parent_run_id' not in value:raise ValueError('network Android requires explicit performance policy')
    return value


class DynamicAllocator:
    def __init__(self,store,github,masters,policy):
        self.store=store;self.github=github;self.policy=policy;self.masters=masters
        if set(masters)!=set(policy['profiles']) or len(set(masters.values()))!=len(masters):raise ValueError('independent profile-specific masters required')
        for master in masters.values():
            if not isinstance(master,str) or not 48<=len(master)<=256 or any(c.isspace() for c in master):raise ValueError('bounded dynamic profile master required')
        with store.lock,store.db:
            store.db.execute('''CREATE TABLE IF NOT EXISTS dynamic_allocations(
 session TEXT PRIMARY KEY,profile TEXT NOT NULL,state TEXT NOT NULL,run_id INTEGER,created INTEGER NOT NULL,
 updated INTEGER NOT NULL,cancel_state TEXT NOT NULL DEFAULT 'none')''')
            store.db.execute('''CREATE TABLE IF NOT EXISTS dynamic_worker_keys(
 session TEXT PRIMARY KEY,profile TEXT NOT NULL,digest TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)''')
            store.db.execute("UPDATE dynamic_allocations SET state='uncertain' WHERE state='dispatching'")
            store.db.execute("UPDATE dynamic_allocations SET cancel_state='uncertain' WHERE cancel_state='requesting'")

    def workflow(self,profile):
        return 'lab-performance-worker.yml' if 'performance_parent_run_id' in self.policy else WORKFLOWS[profile]

    def dispatch_inputs(self,sid,profile):
        values={'session_id':sid,'expected_sha':self.policy['expected_sha'],'confirm_submitted_execution':'true'}
        if 'performance_parent_run_id' in self.policy:
            values.update({'profile':profile,'controller_run_id':str(self.policy['performance_parent_run_id']),'confirm_performance_host':'true'})
        return values

    def reserve(self,sid):
        opaque(sid);store=self.store
        with store.lock,store.db:
            store.db.execute('BEGIN IMMEDIATE')
            previous=store.db.execute('SELECT state,run_id FROM dynamic_allocations WHERE session=?',(sid,)).fetchone()
            if previous:return {'state':previous[0],'run_id':previous[1]}
            session=store.session(sid);profile=session['profile']
            if profile not in self.policy['profiles'] or not session['sample_id'] or session['state']!='requested':raise ValueError('unallocated admitted dynamic session required')
            if not store.db.execute("SELECT 1 FROM operations WHERE session=? AND method='dynamic.prepare' AND state='queued'",(sid,)).fetchone():
                raise ValueError('explicit queued preparation required before allocation')
            now=int(time.time());credential=worker_token(self.masters[profile],sid,profile)
            store._capacity(8192)
            store.db.execute('INSERT INTO dynamic_allocations(session,profile,state,created,updated) VALUES (?,?,?,?,?)',(sid,profile,'dispatching',now,now))
            store.db.execute('INSERT INTO dynamic_worker_keys VALUES (?,?,?,?,0)',
                (sid,profile,hashlib.sha256(credential.encode()).hexdigest(),now+self.policy['worker_ttl_seconds']))
            store._event(sid,'allocation.reserved',{'profile':profile,'workflow':self.workflow(profile),
                'containment_verified':False,'automatic_retry':False})
        state='dispatched'
        try:
            status,_=self.github._request('POST','/actions/workflows/'+self.workflow(profile)+'/dispatches',{
                'ref':self.policy['ref'],'inputs':self.dispatch_inputs(sid,profile)})
            if status!=204:state='uncertain'
        except Rejected:state='rejected'
        except Exception:state='uncertain'
        with store.lock,store.db:
            store.db.execute('UPDATE dynamic_allocations SET state=?,updated=? WHERE session=?',(state,int(time.time()),sid))
            if state=='rejected':
                store.db.execute('UPDATE dynamic_worker_keys SET revoked=1 WHERE session=?',(sid,))
                current=store.session(sid)
                if current['state']=='requested':store.transition(sid,'failed',current['revision'])
            store._event(sid,'allocation.'+state,{'profile':profile,'automatic_retry':False})
        return {'state':state,'run_id':None}

    def runs(self,profile):
        status,value=self.github._request('GET','/actions/workflows/'+self.workflow(profile)+'/runs?event=workflow_dispatch&per_page=100')
        if status!=200 or not isinstance(value,dict) or not isinstance(value.get('workflow_runs'),list) or len(value['workflow_runs'])>100:
            raise ValueError('bounded dynamic Actions inventory unavailable')
        return value['workflow_runs']

    def reconcile(self,sid,runs):
        store=self.store
        with store.lock:
            allocation=store.db.execute('SELECT profile,state,run_id,cancel_state FROM dynamic_allocations WHERE session=?',(sid,)).fetchone()
        if not allocation:raise ValueError('dynamic allocation unavailable')
        profile,state,previous_run,cancel=allocation
        matches=[run for run in runs if isinstance(run,dict)
            and run.get('display_title')=='Allocated private dynamic '+profile+' '+sid+(' '+self.policy['expected_sha'] if 'performance_parent_run_id' in self.policy else '')
            and ('performance_parent_run_id' in self.policy or run.get('head_sha')==self.policy['expected_sha']) and run.get('event')=='workflow_dispatch'
            and run.get('path')=='.github/workflows/'+self.workflow(profile) and isinstance(run.get('actor'),dict)
            and (run['actor'].get('login','').lower()==self.github.repository.split('/')[0].lower()
                or ('performance_parent_run_id' in self.policy and run['actor'].get('login')=='github-actions[bot]'))]
        if len(matches)>1:raise ValueError('duplicate dynamic allocations require reconciliation')
        if not matches:
            with store.lock,store.db:store.db.execute('UPDATE dynamic_allocations SET updated=? WHERE session=?',(int(time.time()),sid))
            return {'state':state,'run_id':previous_run,'remote_run_visible':False}
        run=matches[0];run_id=run.get('id');remote=run.get('status')
        if type(run_id) is not int or run_id<1 or (previous_run and previous_run!=run_id) or remote not in ('requested','waiting','pending','queued','in_progress','completed'):
            raise ValueError('dynamic remote lifecycle identity conflict')
        current=store.session(sid)
        if current['state'] in ('failed','cancelled','lost') and remote!='completed' and cancel=='none':
            with store.lock,store.db:
                changed=store.db.execute("UPDATE dynamic_allocations SET cancel_state='requesting' WHERE session=? AND cancel_state='none'",(sid,)).rowcount
            if changed:
                outcome='accepted'
                try:self.github.cancel(run_id)
                except Rejected:outcome='rejected'
                except Exception:outcome='uncertain'
                with store.lock,store.db:
                    store.db.execute('UPDATE dynamic_allocations SET cancel_state=? WHERE session=?',(outcome,sid))
                    store._event(sid,'allocation.cancel_'+outcome,{'automatic_retry':False,'cleanup_confirmed':False})
        desired='completed' if remote=='completed' else 'running'
        with store.lock,store.db:
            store.db.execute('UPDATE dynamic_allocations SET state=?,run_id=?,updated=? WHERE session=?',(desired,run_id,int(time.time()),sid))
            if desired=='completed':
                store.db.execute('UPDATE dynamic_worker_keys SET revoked=1 WHERE session=?',(sid,))
                current=store.session(sid)
                if current['state'] not in ('finished','failed','cancelled','lost'):
                    store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE session=? AND state='running'",(int(time.time()),sid))
                    store.db.execute("UPDATE sessions SET state='lost',revision=revision+1,updated=? WHERE id=?",(int(time.time()),sid))
                    store.db.execute("UPDATE operations SET state='cancelled' WHERE session=? AND state='queued'",(sid,))
                    store._event(sid,'allocation.exited_without_completion',{'cleanup_confirmed':False,'automatic_retry':False})
        return {'state':desired,'run_id':run_id}

    def tick(self):
        store=self.store;now=int(time.time())
        with store.lock,store.db:
            expired=store.db.execute('SELECT session FROM dynamic_worker_keys WHERE expires<=? AND revoked=0',(now,)).fetchall()
            store.db.execute('UPDATE dynamic_worker_keys SET revoked=1 WHERE expires<=?',(now,))
            for (sid,) in expired:
                current=store.session(sid)
                if current['state'] not in ('finished','failed','cancelled','lost'):
                    store.db.execute("UPDATE sessions SET state='lost',revision=revision+1,updated=? WHERE id=?",(now,sid))
                    store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE session=? AND state='running'",(now,sid))
                    store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(now,sid))
                    store._event(sid,'evidence.risk',{'message':'Dynamic worker credential expired; no automatic allocation replay'})
            placeholders=','.join('?' for _ in self.policy['profiles'])
            queued=store.db.execute("SELECT id,profile FROM sessions WHERE state='requested' AND profile IN ("+placeholders+") AND id NOT IN (SELECT session FROM dynamic_allocations) AND EXISTS (SELECT 1 FROM operations WHERE operations.session=sessions.id AND method='dynamic.prepare' AND state='queued') ORDER BY created,id LIMIT 16",tuple(self.policy['profiles'])).fetchall()
            active=store.db.execute("SELECT session,profile FROM dynamic_allocations WHERE state IN ('dispatched','uncertain','running') ORDER BY updated LIMIT 32").fetchall()
        for sid,profile in queued:
            if profile in self.policy['profiles']:
                try:self.reserve(sid)
                except Exception:print('Dynamic reservation deferred; no inferred dispatch or replay',flush=True)
        inventories={}
        for sid,profile in active:
            try:
                if profile not in inventories:inventories[profile]=self.runs(profile)
                self.reconcile(sid,inventories[profile])
            except Exception:print('Dynamic lifecycle observation deferred; no redispatch',flush=True)


PHASE='arguments'

def main():
    global PHASE
    parser=argparse.ArgumentParser()
    for name in ('state-dir','policy','pat-file','worker-master-file'):parser.add_argument('--'+name,required=True)
    args=parser.parse_args();os.umask(0o077)
    PHASE='policy-and-credentials'
    policy=policy_file(args.policy);pat=read_secret(args.pat_file);masters=json.loads(read_secret(args.worker_master_file))
    if any(value==pat for value in masters.values()):raise ValueError('dispatch and worker authority must differ')
    root=Path(args.state_dir)
    if (not root.is_absolute() or any(p.is_symlink() for p in (root,*root.parents))
            or not root.is_dir() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077):
        raise ValueError('private owned dynamic allocator state required')
    PHASE='evidence-open'
    store=EvidenceStore(root/'evidence')
    lock=os.open(root/'.dynamic-allocator-lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    info=os.fstat(lock)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
        os.close(lock);store.db.close();raise ValueError('private single-owner allocator lock required')
    stop=threading.Event()
    for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda *_:stop.set())
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        PHASE='allocator-initialize'
        allocator=DynamicAllocator(store,GitHub(policy['repository'],policy['ref'],pat),masters,policy)
        PHASE='service-lease'
        with Lease(store,'dynamic-allocator',list(policy['profiles'])):
            while not stop.is_set():
                try:allocator.tick()
                except Exception:print('Dynamic lifecycle observation deferred; no inferred dispatch or automatic replay',flush=True)
                stop.wait(15)
    finally:os.close(lock);store.db.close()


if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('ALLOCATOR_DIAG '+json.dumps({'phase':PHASE,'category':type(exc).__name__,'errno':getattr(exc,'errno',None)},sort_keys=True),flush=True)
        raise SystemExit('Trusted dynamic allocator stopped; private authority withheld; no dispatch fallback') from None
