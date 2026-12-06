#!/usr/bin/env python3
"""Session/job-scoped remote static-worker authority. BUILD ONLY / UNVERIFIED.

A tool worker can read only its one immutable sample and submit only its one
fixed static tool report. It has no caller, Android-worker, PAT or Drive key.
"""
import base64
import hashlib
import hmac
import io
import json
import re
import time

from quarantine import opaque


def token(master,job_id):
    opaque(job_id)
    if not isinstance(master,str) or len(master)<48:raise ValueError('independent worker master required')
    return base64.urlsafe_b64encode(hmac.new(master.encode(),('artex-static-tool-worker-v1:'+job_id).encode(),hashlib.sha256).digest()).decode().rstrip('=')

class ToolWorkerProtocol:
    def __init__(self,controller):
        self.controller=controller;self.store=controller.evidence
        with self.store.lock,self.store.db:
            self.store.db.execute('''CREATE TABLE IF NOT EXISTS tool_worker_keys(
 job TEXT PRIMARY KEY,digest TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)''')

    def authorize(self,job_id,supplied):
        opaque(job_id)
        if not isinstance(supplied,str) or not supplied.startswith('Bearer '):return False
        digest=hashlib.sha256(supplied[7:].encode()).hexdigest()
        with self.store.lock:
            row=self.store.db.execute('SELECT digest,expires,revoked FROM tool_worker_keys WHERE job=?',(job_id,)).fetchone()
        return bool(row and not row[2] and row[1]>int(time.time()) and hmac.compare_digest(row[0],digest))

    def _job(self,job_id):
        with self.store.lock:
            row=self.store.db.execute('SELECT session FROM static_tool_jobs WHERE id=?',(opaque(job_id),)).fetchone()
            if not row:raise ValueError('private tool allocation unavailable')
            job=self.controller.tool_jobs.get(row[0],job_id);session=self.store.session(row[0])
        if session['profile']!='static' or not session['sample_id']:raise ValueError('static sample allocation required')
        return job,session

    def describe(self,job_id):
        job,session=self._job(job_id)
        if job['state'] not in ('allocated','running') or session['state'] in ('cancelled','lost'):
            return {'stop':True,'state':job['state']}
        metadata,_=self.controller.samples.item(session['sample_id'])
        with self.store.lock:
            allocation=self.store.db.execute('SELECT image_ref FROM tool_allocations WHERE job=?',(job_id,)).fetchone()
        if not allocation:raise ValueError('static image allocation unavailable')
        return {'image_ref':allocation[0],'stop':False,'job_id':job_id,'tool':job['tool'],'sample':{key:metadata[key] for key in ('sample_id','length','sha256')},
                'sample_execution':False,'full_analysis_complete':False}

    def read(self,job_id,offset):
        job,session=self._job(job_id)
        if job['state'] not in ('allocated','running') or session['state'] in ('cancelled','lost'):raise ValueError('tool allocation not accepting ingress')
        metadata,path=self.controller.samples.item(session['sample_id'])
        if type(offset) is not int or not 0<=offset<=metadata['length']:raise ValueError('sample ingress cursor')
        with path.open('rb') as source:source.seek(offset);raw=source.read(256*1024)
        return {'offset':offset,'length':metadata['length'],'sha256':metadata['sha256'],'base64':base64.b64encode(raw).decode()}

    def heartbeat(self,job_id):
        job,session=self._job(job_id)
        with self.store.lock,self.store.db:
            if job['state']=='allocated':
                self.store.db.execute("UPDATE static_tool_jobs SET state='running',updated=? WHERE id=? AND state='allocated'",(int(time.time()),job_id))
                self.store._event(session['session_id'],'tool.worker_started',{'job_id':job_id,'tool':job['tool']})
            elif job['state']=='running':
                self.store.db.execute('UPDATE static_tool_jobs SET updated=? WHERE id=?',(int(time.time()),job_id))
        return {'stop':job['state'] not in ('allocated','running') or session['state'] in ('cancelled','lost')}

    def complete(self,job_id,report):
        with self.store.lock:return self._complete(job_id,report)

    def _complete(self,job_id,report):
        job,session=self._job(job_id);sid=session['session_id']
        raw=json.dumps(report,sort_keys=True,allow_nan=False).encode()
        if len(raw)>2*1024**2:raise ValueError('remote static report capacity')
        digest=hashlib.sha256(raw).hexdigest()
        if job['state']=='succeeded':
            if not job['blob_id'] or self.store.blob(sid,job['blob_id'])[0]['sha256']!=digest:raise ValueError('static completion identity conflict')
            return job
        if job['state'] not in ('allocated','running','cancel_requested','ambiguous'):raise ValueError('remote tool completion unavailable')
        metadata,_=self.controller.samples.item(session['sample_id'])
        if not isinstance(report,dict) or set(report)!={'schema_version','tool','tool_version','sha256','length','result','scope','provenance'}:
            raise ValueError('remote static report shape')
        if not isinstance(report['tool_version'],str) or not 1<=len(report['tool_version'])<=128 or not isinstance(report['result'],dict):raise ValueError('remote static tool result metadata')
        if report['schema_version']!=1 or report['tool']!=job['tool'] or report['sha256']!=metadata['sha256'] or report['length']!=metadata['length']:
            raise ValueError('remote static report identity')
        if not isinstance(report['scope'],dict) or report['scope'].get('sample_execution') is not False or report['scope'].get('full_analysis_complete') is not False:
            raise ValueError('remote static report scope')
        provenance=report['provenance']
        if not isinstance(provenance,dict) or provenance.get('job_id')!=job_id or provenance.get('sample_id')!=session['sample_id']:
            raise ValueError('remote static provenance identity')
        if set(provenance)!={'worker_image_ref','worker_image_id','job_id','sample_id','untrusted'} or provenance['untrusted'] is not True or not isinstance(provenance['worker_image_id'],str) or not re.fullmatch('sha256:[0-9a-f]{64}',provenance['worker_image_id']):raise ValueError('remote static provenance shape')
        with self.store.lock:
            allocation=self.store.db.execute('SELECT image_ref FROM tool_allocations WHERE job=?',(job_id,)).fetchone()
        if not allocation or provenance.get('worker_image_ref')!=allocation[0]:raise ValueError('static image policy mismatch')
        # Allocated can complete before the first heartbeat acknowledgement.
        with self.store.lock,self.store.db:
            if job['state']=='allocated':self.store.db.execute("UPDATE static_tool_jobs SET state='running' WHERE id=? AND state='allocated'",(job_id,))
        artifact=self.store.put_blob(sid,'report',io.BytesIO(raw),len(raw),digest)
        return self.controller.tool_jobs.finish(sid,job_id,artifact['blob_id'])

    def fail(self,job_id,category):
        with self.store.lock:return self._fail(job_id,category)

    def _fail(self,job_id,category):
        if category not in ('worker_unavailable','worker_failed','output_invalid'):raise ValueError('fixed failure category required')
        job,session=self._job(job_id)
        if job['state'] in ('failed','cancelled'):return job
        with self.store.lock,self.store.db:
            if job['state']=='allocated':self.store.db.execute("UPDATE static_tool_jobs SET state='running' WHERE id=? AND state='allocated'",(job_id,))
        return self.controller.tool_jobs.finish(session['session_id'],job_id,error=category)
