#!/usr/bin/env python3
"""Durable supplemental static-tool jobs. No shell or image chosen by callers.

Requests alone do not install tools or imply a running worker. A trusted host
operator must separately enable a reviewed immutable toolbox image/daemon.
"""
import hashlib
import json
import time

from evidence_store import encoded
from quarantine import opaque

TOOLS=frozenset(('pefile','lief','yara','disassemble'))

class ToolJobs:
    def __init__(self,store,recover=False):
        self.store=store
        with store.lock,store.db:
            store.db.executescript('''CREATE TABLE IF NOT EXISTS static_tool_jobs(
 id TEXT PRIMARY KEY,session TEXT NOT NULL,tool TEXT NOT NULL,digest TEXT NOT NULL,
 state TEXT NOT NULL,created INTEGER NOT NULL,updated INTEGER NOT NULL,blob TEXT,error TEXT);
CREATE INDEX IF NOT EXISTS static_tool_queue ON static_tool_jobs(state,created,id);
CREATE TABLE IF NOT EXISTS static_tool_claims(job TEXT PRIMARY KEY,kind TEXT NOT NULL,claimed INTEGER NOT NULL);''')
            if recover:
                rows=store.db.execute("SELECT id,session FROM static_tool_jobs WHERE state='running' AND id NOT IN (SELECT job FROM static_tool_claims WHERE kind='remote')").fetchall()
                for job_id,sid in rows:
                    store.db.execute("UPDATE static_tool_jobs SET state='ambiguous',updated=? WHERE id=?",(int(time.time()),job_id))
                    store._event(sid,'tool.consumer_restart',{'job_id':job_id,'state':'ambiguous','automatic_replay':False})

    def enqueue(self,sid,job_id,tool):
        opaque(sid);opaque(job_id)
        if not isinstance(tool,str) or tool not in TOOLS:raise ValueError('reviewed static tool unavailable')
        digest=hashlib.sha256(encoded({'session_id':sid,'tool':tool})).hexdigest();store=self.store
        with store.lock,store.db:
            previous=store.db.execute('SELECT session,digest FROM static_tool_jobs WHERE id=?',(job_id,)).fetchone()
            if previous:
                if previous!=(sid,digest):raise ValueError('static tool job identity conflict')
                return self.get(sid,job_id)
            session=store.session(sid)
            if session['profile']!='static' or not session['sample_id'] or session['state'] in ('cancelled','lost'):
                raise ValueError('active/finished static sample session required')
            store._capacity(8192);now=int(time.time())
            store.db.execute('INSERT INTO static_tool_jobs VALUES (?,?,?,?,?,?,?,NULL,NULL)',(job_id,sid,tool,digest,'queued',now,now))
            store._event(sid,'tool.queued',{'job_id':job_id,'tool':tool,'worker_ready_implied':False})
        return self.get(sid,job_id)

    def get(self,sid,job_id):
        opaque(sid);opaque(job_id)
        with self.store.lock:
            self.store.session(sid)
            row=self.store.db.execute('SELECT id,tool,state,created,updated,blob,error FROM static_tool_jobs WHERE id=? AND session=?',(job_id,sid)).fetchone()
        if not row:raise ValueError('private static tool job unavailable')
        value=dict(zip(('job_id','tool','state','created_at','updated_at','blob_id','error_category'),row))
        with self.store.lock:
            claim=self.store.db.execute('SELECT kind FROM static_tool_claims WHERE job=?',(job_id,)).fetchone()
        value['worker_location']='separate-hosted-runner' if claim and claim[0]=='remote' else 'controller-host' if claim else None
        value['allocation']=None
        with self.store.lock:
            present=self.store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='tool_allocations'").fetchone()
            allocation=self.store.db.execute('SELECT state,run_id,cancel_state,image_ref FROM tool_allocations WHERE job=?',(job_id,)).fetchone() if present else None
        if allocation:
            value['allocation']={'state':allocation[0],'remote_run_correlated':allocation[1] is not None,'cancel_state':allocation[2],
                'reviewed_image_ref':allocation[3],'automatic_redispatch':False,'cleanup_confirmed':False}
        if value['blob_id']:value['evidence']=self.store.blob(sid,value['blob_id'])[0]
        return {**value,'worker_location_attested':False,'sample_execution':False,'full_analysis_complete':False}

    def catalog(self,sid,after=''):
        opaque(sid)
        if after:opaque(after)
        with self.store.lock:
            self.store.session(sid)
            rows=self.store.db.execute('SELECT id FROM static_tool_jobs WHERE session=? AND id>? ORDER BY id LIMIT 101',(sid,after)).fetchall()
        return {'jobs':[self.get(sid,row[0]) for row in rows[:100]],'has_more':len(rows)>100,'next_after':rows[min(100,len(rows))-1][0] if rows else after}

    def cancel(self,sid,job_id,expected_state):
        with self.store.lock,self.store.db:
            job=self.get(sid,job_id)
            if job['state'] in ('succeeded','failed','cancelled','cancel_requested'):return job
            if expected_state!=job['state']:raise ValueError('static tool cancellation state conflict')
            desired='cancel_requested' if job['state'] in ('allocated','running','ambiguous') else 'cancelled'
            self.store.db.execute('UPDATE static_tool_jobs SET state=?,updated=? WHERE id=? AND session=?',
                (desired,int(time.time()),job_id,sid))
            self.store._event(sid,'tool.cancel_requested',{'job_id':job_id,'state':desired,'cleanup_confirmed':False})
        return self.get(sid,job_id)

    def reconcile(self):
        with self.store.lock,self.store.db:
            self.store.db.execute("UPDATE static_tool_jobs SET state='cancelled',updated=? WHERE state='queued' AND session IN (SELECT id FROM sessions WHERE state IN ('cancelled','lost'))",(int(time.time()),))

    def claim(self):
        store=self.store
        with store.lock,store.db:
            row=store.db.execute("SELECT j.id,j.session,j.tool,s.sample_id FROM static_tool_jobs j JOIN sessions s ON s.id=j.session WHERE j.state='queued' AND s.profile='static' AND s.state NOT IN ('cancelled','lost') ORDER BY j.created,j.rowid LIMIT 1").fetchone()
            if not row:return None
            changed=store.db.execute("UPDATE static_tool_jobs SET state='running',updated=? WHERE id=? AND state='queued'",(int(time.time()),row[0])).rowcount
            if changed!=1:return None
            store.db.execute("INSERT INTO static_tool_claims VALUES (?,'local',?)",(row[0],int(time.time())))
            store._event(row[1],'tool.claimed',{'job_id':row[0],'tool':row[2]})
        return dict(zip(('job_id','session_id','tool','sample_id'),row))

    def finish(self,sid,job_id,blob_id=None,error=None):
        opaque(sid);opaque(job_id)
        if blob_id is not None:self.store.blob(sid,opaque(blob_id))
        if error not in (None,'worker_unavailable','worker_failed','output_invalid','session_cancelled'):
            raise ValueError('fixed private failure category required')
        with self.store.lock,self.store.db:
            current=self.get(sid,job_id)
            if current['state'] not in ('running','ambiguous','cancel_requested'):raise ValueError('static tool completion conflict')
            session=self.store.session(sid)
            state='cancelled' if session['state'] in ('cancelled','lost') or current['state']=='cancel_requested' else 'failed' if error else 'succeeded'
            self.store.db.execute('UPDATE static_tool_jobs SET state=?,updated=?,blob=?,error=? WHERE id=? AND session=?',
                (state,int(time.time()),blob_id,error,job_id,sid))
            self.store._event(sid,'tool.completed',{'job_id':job_id,'tool':current['tool'],'state':state,'blob_id':blob_id,'error_category':error})
        return self.get(sid,job_id)
