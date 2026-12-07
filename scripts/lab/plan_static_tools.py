#!/usr/bin/env python3
"""Optional deterministic supplemental static-plan phase. BUILD ONLY.

Policy is captured on plan creation, not silently applied to existing plans.
Selection uses one existing bounded base report, never filenames, shell input,
LLM-produced commands or submitted code. Unsupported/failed tools remain scope
limitations; an ambiguous job blocks the plan rather than being recreated.
"""
import hashlib
import json
import time
import uuid

POLICY='bounded-static-supplement-v1'


def identity(plan_id,tool):
    return str(uuid.UUID(bytes=hashlib.sha256((plan_id+':supplement:'+tool).encode()).digest()[:16],version=4))


def initialize(store):
    with store.lock,store.db:
        store.db.execute('''CREATE TABLE IF NOT EXISTS plan_static_tools(
 plan TEXT PRIMARY KEY,policy TEXT NOT NULL,selection TEXT,source_blob TEXT,created INTEGER NOT NULL)''')


def reserve(store,plan_id):
    # Called inside the parent's plan reservation transaction.
    store.db.execute('INSERT INTO plan_static_tools VALUES (?,?,NULL,NULL,?)',(plan_id,POLICY,int(time.time())))


def progress(controller,plan):
    store=controller.evidence;sid=plan['session_id'];plan_id=plan['plan_id']
    with store.lock:
        row=store.db.execute('SELECT policy,selection,source_blob FROM plan_static_tools WHERE plan=?',(plan_id,)).fetchone()
        if not row:return {'configured':False,'complete':True}
        if row[0]!=POLICY:raise ValueError('static plan policy is unavailable')
        selection=json.loads(row[1]) if row[1] else None
        if selection is None:
            # Only the trusted base consumer emits this event; supplemental tool
            # and final reports have distinct event kinds.
            report=store.db.execute("SELECT body FROM events WHERE session=? AND kind='report' ORDER BY seq LIMIT 1",(sid,)).fetchone()
            if not report:return {'configured':True,'complete':False,'blocked':'base_report_missing'}
            blob_id=json.loads(report[0])['evidence']['blob_id'];metadata,path=store.blob(sid,blob_id)
            if metadata['kind']!='report' or metadata['length']>2*1024**2:raise ValueError('bounded base report required')
            raw=path.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=metadata['sha256']:raise ValueError('base report integrity unavailable')
            value=json.loads(raw)
            if value.get('tool')!='artex-bounded-triage' or value.get('scope',{}).get('sample_execution') is not False:
                raise ValueError('static base report provenance unavailable')
            sample,_=controller.samples.item(plan['sample_id'])
            if value.get('sha256')!=sample['sha256'] or value.get('length')!=sample['length']:raise ValueError('static base report sample mismatch')
            content=value.get('content',{});kind=content.get('header_kind');selection=['yara']
            if kind=='PE_candidate':
                selection+=['pefile','lief']
                if content.get('pe',{}).get('machine') in ('x86','x86_64'):selection.append('disassemble')
            elif kind=='ELF':selection.append('lief')
            with store.db:
                store.db.execute('UPDATE plan_static_tools SET selection=?,source_blob=? WHERE plan=? AND selection IS NULL',
                    (json.dumps(selection),blob_id,plan_id))
                store._event(sid,'plan.static_tools_selected',{'plan_id':plan_id,'policy':POLICY,'tools':selection,'source_blob':blob_id,
                    'sample_execution':False,'full_analysis_complete':False})
        jobs=[controller.tool_jobs.enqueue(sid,identity(plan_id,tool),tool) for tool in selection]
        if any(job['state']=='ambiguous' for job in jobs):return {'configured':True,'complete':False,'blocked':'ambiguous_static_tool_requires_reconciliation'}
        return {'configured':True,'complete':all(job['state'] in ('succeeded','failed','cancelled') for job in jobs),
            'failed_or_cancelled':any(job['state'] in ('failed','cancelled') for job in jobs)}


def cancel(controller,plan):
    store=controller.evidence
    with store.lock:
        row=store.db.execute('SELECT selection FROM plan_static_tools WHERE plan=?',(plan['plan_id'],)).fetchone()
        if not row:return False
        # No new job is introduced merely to cancel a not-yet-selected phase.
        for tool in json.loads(row[0]) if row[0] else []:
            job_id=identity(plan['plan_id'],tool)
            exists=store.db.execute('SELECT 1 FROM static_tool_jobs WHERE id=?',(job_id,)).fetchone()
            if exists:
                job=controller.tool_jobs.get(plan['session_id'],job_id)
                controller.tool_jobs.cancel(plan['session_id'],job_id,job['state'])
        return True
