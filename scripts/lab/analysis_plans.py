#!/usr/bin/env python3
"""Resumable evidence-linked analysis plans using existing enabled capabilities.

This is a deterministic execution coordinator, not an LLM or malware verdict.
A static plan never escalates into dynamic execution. The fixture plan accepts
no submitted sample. Plan identities and operation IDs survive process restarts.
"""
import hashlib
import json
import time
import uuid

from evidence_store import encoded
from quarantine import opaque
import plan_static_tools
import static_assessment

FIXTURE_STEPS=('fixture.prepare','fixture.launch','fixture.observe','fixture.advance',
               'fixture.observe','fixture.screen','fixture.logs','fixture.stop')
TERMINAL=frozenset(('finished','failed','cancelled','lost','blocked'))


def derived(identity,label):
    opaque(identity)
    return str(uuid.UUID(bytes=hashlib.sha256((identity+':'+label).encode()).digest()[:16],version=4))


class Plans:
    def __init__(self,controller):
        self.controller=controller;self.store=controller.evidence
        plan_static_tools.initialize(self.store)
        with self.store.lock,self.store.db:
            self.store.db.execute('''CREATE TABLE IF NOT EXISTS analysis_plans(
 id TEXT PRIMARY KEY,digest TEXT NOT NULL,profile TEXT NOT NULL,sample TEXT,
 state TEXT NOT NULL,session TEXT NOT NULL,batch TEXT,revision INTEGER NOT NULL,
 created INTEGER NOT NULL,updated INTEGER NOT NULL,reason TEXT)''')
            self.store.db.execute('''CREATE TABLE IF NOT EXISTS plan_static_assessment(
 plan TEXT PRIMARY KEY,policy TEXT NOT NULL,created INTEGER NOT NULL)''')

    def create(self,plan_id,profile,sample_id):
        opaque(plan_id)
        if profile not in ('static','android-fixture'):raise ValueError('plan capability unavailable')
        if profile=='static':self.controller.samples.item(opaque(sample_id))
        elif sample_id is not None:raise ValueError('fixture plan cannot accept submitted samples')
        digest=hashlib.sha256(encoded({'profile':profile,'sample_id':sample_id})).hexdigest()
        sid=derived(plan_id,'session');batch=derived(plan_id,'fixture-macro') if profile=='android-fixture' else None
        with self.store.lock,self.store.db:
            previous=self.store.db.execute('SELECT digest FROM analysis_plans WHERE id=?',(plan_id,)).fetchone()
            if previous:
                if previous[0]!=digest:raise ValueError('plan identity conflict')
                return self.get(plan_id)
            self.store._capacity(8192)
            # Plan and deterministic session are reserved in one transaction.
            # Never orphan a second session after interruption or retry.
            now=int(time.time())
            self.store.db.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)',
                (sid,derived(plan_id,'task'),sample_id,profile,'requested',now,now,0))
            self.store._event(sid,'session.created',{'profile':profile,'state':'requested'})
            self.store.db.execute('INSERT INTO analysis_plans VALUES (?,?,?,?,?,?,?,0,?,?,NULL)',
                (plan_id,digest,profile,sample_id,'queued',sid,batch,now,now))
            if profile=='static':
                self.store.db.execute('INSERT INTO plan_static_assessment VALUES (?,?,?)',
                    (plan_id,static_assessment.POLICY,now))
                if getattr(self.controller,'static_plan_tools_enabled',False):
                    plan_static_tools.reserve(self.store,plan_id)
            self.store._event(sid,'plan.created',{'plan_id':plan_id,'profile':profile,'deterministic_coordinator':True})
        return self.get(plan_id)

    def get(self,plan_id):
        opaque(plan_id)
        with self.store.lock:
            row=self.store.db.execute('SELECT id,profile,sample,state,session,batch,revision,created,updated,reason FROM analysis_plans WHERE id=?',(plan_id,)).fetchone()
        if not row:raise ValueError('plan unavailable')
        value=dict(zip(('plan_id','profile','sample_id','state','session_id','batch_id','revision','created_at','updated_at','reason'),row))
        with self.store.lock:
            phase=self.store.db.execute('SELECT policy,selection,source_blob FROM plan_static_tools WHERE plan=?',(plan_id,)).fetchone()
            value['supplemental_static_phase']={'policy':phase[0],'selected_tools':json.loads(phase[1]) if phase[1] else None,'source_blob':phase[2]} if phase else None
            assessment_policy=self.store.db.execute('SELECT policy FROM plan_static_assessment WHERE plan=?',(plan_id,)).fetchone()
            value['static_assessment_policy']=assessment_policy[0] if assessment_policy else None
            has_reports=self.store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='analysis_reports'").fetchone()
            report_id=derived(plan_id,'final-report')
            report=self.store.db.execute('SELECT blob FROM analysis_reports WHERE id=? AND session=?',(report_id,value['session_id'])).fetchone() if has_reports else None
            value['final_report']={'report_id':report_id,'blob_id':report[0]} if report else None
            terminal_id=derived(plan_id,'terminal-report')
            terminal=self.store.db.execute('SELECT blob FROM analysis_reports WHERE id=? AND session=?',(terminal_id,value['session_id'])).fetchone() if has_reports else None
            value['terminal_report']={'report_id':terminal_id,'blob_id':terminal[0]} if terminal else None
        value['full_analysis_complete']=False
        return value

    def catalog(self,after=0):
        if type(after) is not int or after<0:raise ValueError('invalid plan catalog cursor')
        with self.store.lock:
            rows=self.store.db.execute('SELECT rowid,id FROM analysis_plans WHERE rowid>? ORDER BY rowid LIMIT 101',(after,)).fetchall()
        return {'plans':[self.get(row[1]) for row in rows[:100]],'has_more':len(rows)>100,
                'next_after':rows[min(len(rows),100)-1][0] if rows else after}

    def _state(self,plan,state,reason=None):
        with self.store.lock,self.store.db:
            current=self.get(plan['plan_id'])
            if current['revision']!=plan['revision']:return self.get(plan['plan_id'])
            self.store.db.execute('UPDATE analysis_plans SET state=?,reason=?,revision=revision+1,updated=? WHERE id=? AND revision=?',
                (state,reason,int(time.time()),plan['plan_id'],plan['revision']))
            self.store._event(plan['session_id'],'plan.state',{'plan_id':plan['plan_id'],'state':state,'reason':reason})
        return self.get(plan['plan_id'])

    def _finish(self,plan,reason):
        # Assemble only existing evidence and explicitly incomplete-scope report.
        # A failed artifact write leaves the plan retryable rather than claiming
        # completion without its promised private report.
        if plan['profile']=='static':
            with self.store.lock:
                policy=self.store.db.execute('SELECT policy FROM plan_static_assessment WHERE plan=?',
                    (plan['plan_id'],)).fetchone()
            # Old plans retain their original report policy after restore.
            if policy:
                if policy[0]!=static_assessment.POLICY:raise ValueError('assessment policy unavailable')
                static_assessment.assessment(self.controller,plan)
        self.controller.findings.report(plan['session_id'],derived(plan['plan_id'],'final-report'))
        return self._state(plan,'finished',reason)

    def _halt(self,plan,state,reason):
        if state not in ('failed','cancelled','lost'):raise ValueError('terminal failure state required')
        # Failure/cancellation must leave a discoverable scoped outcome too.
        # No runtime observation or cleanup claim is fabricated when there is
        # no evidence. Stable identities reconcile partial assembly on restart.
        self.controller.findings.put(plan['session_id'],derived(plan['plan_id'],'terminal-limitation'),{
            'category':'limitation','certainty':'unverified',
            'title':'Analysis plan ended without complete available-profile results',
            'detail':'The plan reached a failed, cancelled or lost state. Partial evidence may exist. '
                     'An interruption or cancellation does not establish rollback, process termination, '
                     'guest cleanup or remote durability. Inspect operation and tool states before any retry.',
            'blob_ids':[],'operation_ids':[]})
        self.controller.findings.report(plan['session_id'],derived(plan['plan_id'],'terminal-report'))
        return self._state(plan,state,reason)

    def cancel(self,plan_id,revision):
        if type(revision) is not int or revision<0:raise ValueError('expected plan revision required')
        with self.store.lock:
            plan=self.get(plan_id)
            if plan['revision']!=revision:raise ValueError('plan revision conflict')
            if plan['state'] in ('finished','failed','cancelled','lost'):return plan
            session=self.store.session(plan['session_id'])
            if plan_static_tools.cancel(self.controller,plan):
                if session['state'] not in ('finished','failed','cancelled','lost'):
                    self.store.transition(session['session_id'],'cancelled',session['revision'])
                return self._halt(plan,'cancelled','supplemental_tool_stop_requested; cleanup_not_implied')
            if session['state']=='finished':
                return self._finish(plan,'session_completed_before_plan_cancellation')
            if session['state'] in ('failed','cancelled','lost'):
                return self._halt(plan,session['state'],'session_completed_before_plan_cancellation')
            if session['state'] not in ('finished','failed','cancelled','lost'):
                self.store.transition(session['session_id'],'cancelled',session['revision'])
            return self._halt(plan,'cancelled','operator_or_agent_cancelled; cleanup_not_implied')

    def advance(self,plan_id):
        # Process-wide controller lock serializes transitions; SQLite identities
        # also make repeated macro submission safe across a crash/restart.
        with self.store.lock:
            plan=self.get(plan_id)
            if plan['state'] in TERMINAL:return plan
            session=self.store.session(plan['session_id'])
            if session['state'] in ('failed','cancelled','lost'):
                return self._halt(plan,session['state'],'session_terminal; no_side_effect_replay')
            with self.store.db:
                ambiguous=self.store.db.execute("SELECT 1 FROM operations WHERE session=? AND state='ambiguous' LIMIT 1",(plan['session_id'],)).fetchone()
            if ambiguous:return self._state(plan,'blocked','ambiguous_action_requires_operator_reconciliation')
            if session['state']=='finished':
                if plan['profile']=='static':
                    phase=plan_static_tools.progress(self.controller,plan)
                    if phase.get('blocked'):return self._state(plan,'blocked',phase['blocked'])
                    if not phase['complete']:
                        if plan['state']!='waiting_tools':return self._state(plan,'waiting_tools','separately_enabled_static_tool_worker_required')
                        return plan
                    if phase.get('failed_or_cancelled'):
                        return self._finish(plan,'available_static_scope_complete_with_failed_or_cancelled_tools; not_a_verdict')
                return self._finish(plan,'available_profile_complete; not_a_full_analysis_verdict')
            if plan['profile']=='static':
                if plan['state']=='queued':return self._state(plan,'waiting_static','trusted_static_consumer_required')
                return plan
            if plan['state']=='queued':
                self.controller.batch(plan['session_id'],plan['batch_id'],list(FIXTURE_STEPS))
                return self._state(plan,'waiting_fixture','private_worker_allocation_required')
            return plan

    def tick(self):
        with self.store.lock:
            rows=self.store.db.execute("SELECT id FROM analysis_plans WHERE state NOT IN ('finished','failed','cancelled','lost','blocked') ORDER BY updated LIMIT 100").fetchall()
        for (plan_id,) in rows:
            try:self.advance(plan_id)
            except Exception:print('Private plan advancement deferred; no inferred success',flush=True)
