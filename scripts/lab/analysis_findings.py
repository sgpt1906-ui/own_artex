#!/usr/bin/env python3
"""Evidence-linked private findings and deterministic report assembly.

Statements remain author assertions, not automatically established truth. No
malware verdict, execution claim or completed-scope claim is inferred from a
session finishing. Sources are existing private blob/operation identities only.
"""
import hashlib
import io
import json
import time

from evidence_store import encoded
from quarantine import opaque

CATEGORIES=frozenset(('behavior','static_indicator','risk','question','limitation'))
CERTAINTIES=frozenset(('observed','inferred','unverified'))

class Findings:
    def __init__(self,store):
        self.store=store
        with store.lock,store.db:
            store.db.executescript('''
CREATE TABLE IF NOT EXISTS analysis_findings(
 id TEXT PRIMARY KEY,session TEXT NOT NULL,digest TEXT NOT NULL,body TEXT NOT NULL,created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS finding_session ON analysis_findings(session,created,id);
CREATE TABLE IF NOT EXISTS analysis_reports(
 id TEXT PRIMARY KEY,session TEXT NOT NULL,digest TEXT NOT NULL,blob TEXT NOT NULL,created INTEGER NOT NULL);
''')

    def put(self,sid,finding_id,body):
        opaque(sid);opaque(finding_id)
        if not isinstance(body,dict) or set(body)!={'category','certainty','title','detail','blob_ids','operation_ids'}:
            raise ValueError('invalid finding shape')
        if body['category'] not in CATEGORIES or body['certainty'] not in CERTAINTIES:raise ValueError('invalid finding classification')
        if not isinstance(body['title'],str) or not 1<=len(body['title'])<=200:raise ValueError('bounded finding title required')
        if not isinstance(body['detail'],str) or not 1<=len(body['detail'].encode())<=8192:raise ValueError('bounded finding detail required')
        for field in ('blob_ids','operation_ids'):
            if not isinstance(body[field],list) or len(body[field])>32:raise ValueError('finding source capacity')
            for identity in body[field]:opaque(identity)
            if len(set(body[field]))!=len(body[field]):raise ValueError('duplicate finding source')
        if body['certainty']=='observed' and not body['blob_ids'] and not body['operation_ids']:
            raise ValueError('observed assertion requires linked private evidence')
        raw=encoded(body).decode();digest=hashlib.sha256(raw.encode()).hexdigest();store=self.store
        with store.lock,store.db:
            store.session(sid)
            previous=store.db.execute('SELECT session,digest FROM analysis_findings WHERE id=?',(finding_id,)).fetchone()
            if previous:
                if previous!=(sid,digest):raise ValueError('finding identity conflict; version under a new identity')
                return {'finding_id':finding_id,'sha256':digest,'existing':True}
            for identity in body['blob_ids']:
                row=store.db.execute('SELECT session FROM blobs WHERE id=?',(identity,)).fetchone()
                if not row or row[0]!=sid:raise ValueError('finding blob outside session')
            for identity in body['operation_ids']:
                row=store.db.execute('SELECT session,state FROM operations WHERE id=?',(identity,)).fetchone()
                if not row or row[0]!=sid:raise ValueError('finding operation outside session')
                if body['certainty']=='observed' and row[1]!='succeeded':raise ValueError('non-success action cannot support an observed assertion')
            store._capacity(len(raw.encode())+8192)
            store.db.execute('INSERT INTO analysis_findings VALUES (?,?,?,?,?)',(finding_id,sid,digest,raw,int(time.time())))
            store._event(sid,'finding.recorded',{'finding_id':finding_id,'category':body['category'],'certainty':body['certainty'],'sha256':digest,'author_assertion':True})
        return {'finding_id':finding_id,'sha256':digest,'existing':False,'author_assertion':True}

    def finalize(self,sid,finding_id,body,report_id):
        """Ordered idempotent writes, not atomic; recover with the same IDs.

        Reduces model round trips without inventing findings or promoting scope.
        Existing report snapshots remain immutable and must include this exact
        finding digest before a successful combined receipt is returned.
        """
        opaque(sid);opaque(finding_id);opaque(report_id)
        with self.store.lock:
            finding=self.put(sid,finding_id,body)
            report=self.report(sid,report_id)
            metadata,path=self.store.blob(sid,report['blob_id'])
            raw=path.read_bytes()
            if hashlib.sha256(raw).hexdigest()!=metadata['sha256']:
                raise ValueError('final report snapshot integrity mismatch')
            snapshot=json.loads(raw)
            if not any(row.get('finding_id')==finding_id and row.get('sha256')==finding['sha256']
                       for row in snapshot.get('findings',[])):
                raise ValueError('immutable report does not include exact finding; inspect saved identities')
            return {'finding':finding,'report':report,'snapshot_includes_finding':True,
                    'atomic':False,'full_analysis_complete':False}

    def catalog(self,sid,after=''):
        opaque(sid)
        if after:opaque(after)
        with self.store.lock:
            self.store.session(sid)
            rows=self.store.db.execute('SELECT id,body,sha256 FROM (SELECT id,body,digest AS sha256 FROM analysis_findings WHERE session=? AND id>? ORDER BY id LIMIT 51)',(sid,after)).fetchall()
        selected=[];used=0
        for identity,body,digest in rows[:50]:
            if selected and used+len(body.encode())>256*1024:break
            selected.append({'finding_id':identity,'body':json.loads(body),'sha256':digest,'untrusted':True,'author_assertion':True});used+=len(body.encode())
        return {'findings':selected,'has_more':len(selected)<len(rows),'next_after':selected[-1]['finding_id'] if selected else after}

    def reports(self,sid,after=''):
        opaque(sid)
        if after:opaque(after)
        with self.store.lock:
            self.store.session(sid)
            rows=self.store.db.execute('SELECT id,blob,created FROM analysis_reports WHERE session=? AND id>? ORDER BY id LIMIT 51',(sid,after)).fetchall()
            reports=[]
            for report_id,blob_id,created in rows[:50]:
                metadata,_=self.store.blob(sid,blob_id)
                reports.append({**metadata,'report_id':report_id,'created_at':created,'immutable':True,'full_analysis_complete':False})
        return {'reports':reports,'has_more':len(rows)>50,'next_after':reports[-1]['report_id'] if reports else after}

    def report(self,sid,report_id):
        opaque(sid);opaque(report_id);store=self.store
        with store.lock:
            session=store.session(sid)
            existing=store.db.execute('SELECT session,blob FROM analysis_reports WHERE id=?',(report_id,)).fetchone()
            if existing:
                if existing[0]!=sid:raise ValueError('report identity conflict')
                metadata,_=store.blob(sid,existing[1]);return {**metadata,'report_id':report_id,'existing':True}
            rows=store.db.execute('SELECT id,body,digest FROM analysis_findings WHERE session=? ORDER BY created,id LIMIT 501',(sid,)).fetchall()
            findings=[];used=0;truncated=len(rows)>500
            for identity,body,digest in rows[:500]:
                if used+len(body.encode())>768*1024:truncated=True;break
                findings.append({'finding_id':identity,'assertion':json.loads(body),'sha256':digest});used+=len(body.encode())
            operations=store.db.execute('SELECT id,method,state FROM operations WHERE session=? ORDER BY created,id LIMIT 1001',(sid,)).fetchall()
            blobs=store.db.execute('SELECT id,kind,sha256,length FROM blobs WHERE session=? ORDER BY created,id LIMIT 1001',(sid,)).fetchall()
            tables={r[0] for r in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            tool_rows=store.db.execute('SELECT id,tool,state,blob,error FROM static_tool_jobs WHERE session=? ORDER BY created,id LIMIT 1001',(sid,)).fetchall() if 'static_tool_jobs' in tables else []
            tools=[dict(zip(('job_id','tool','state','blob_id','error_category'),r)) for r in tool_rows[:1000]]
            static_phase=[]
            if 'plan_static_tools' in tables and 'analysis_plans' in tables:
                for plan_id,policy,selection,source_blob in store.db.execute('SELECT t.plan,t.policy,t.selection,t.source_blob FROM plan_static_tools t JOIN analysis_plans p ON p.id=t.plan WHERE p.session=? ORDER BY t.plan LIMIT 101',(sid,)).fetchall():
                    static_phase.append({'plan_id':plan_id,'policy':policy,'selected_tools':json.loads(selection) if selection else None,'source_blob':source_blob})
            assessment_phases=[]
            if 'plan_static_assessment' in tables and 'analysis_plans' in tables:
                assessment_phases=[{'plan_id':row[0],'policy':row[1],'model_reasoning':False}
                    for row in store.db.execute('SELECT a.plan,a.policy FROM plan_static_assessment a JOIN analysis_plans p ON p.id=a.plan WHERE p.session=? ORDER BY a.plan LIMIT 101',(sid,)).fetchall()]
            baseline_links=[]
            if 'plan_dynamic_baseline' in tables and 'analysis_plans' in tables:
                baseline_links=[{'plan_id':row[0],'static_plan_id':row[1],'static_session_id':row[2],'static_state':row[3]}
                    for row in store.db.execute('SELECT d.plan,d.static_plan,b.session,b.state FROM plan_dynamic_baseline d JOIN analysis_plans p ON p.id=d.plan LEFT JOIN analysis_plans b ON b.id=d.static_plan WHERE p.session=? ORDER BY d.plan LIMIT 101',(sid,)).fetchall()]
            captured_sequence=store.db.execute('SELECT coalesce(max(seq),0) FROM events WHERE session=?',(sid,)).fetchone()[0]
            value={'schema_version':1,'session':session,'created_at':int(time.time()),'findings':findings,'findings_truncated':truncated,
                'operations':[{'operation_id':r[0],'method':r[1],'state':r[2]} for r in operations[:1000]],'operations_truncated':len(operations)>1000,
                'evidence':[{'blob_id':r[0],'kind':r[1],'sha256':r[2],'length':r[3]} for r in blobs[:1000]],'evidence_truncated':len(blobs)>1000,
                'supplemental_tools':tools,'supplemental_tools_truncated':len(tool_rows)>1000,
                'linked_static_baselines':baseline_links[:100],'linked_static_baselines_truncated':len(baseline_links)>100,
                'static_plan_phases':static_phase[:100],'static_plan_phases_truncated':len(static_phase)>100,
                'static_assessment_phases':assessment_phases[:100],'static_assessment_phases_truncated':len(assessment_phases)>100,
                'session_sequence_captured':captured_sequence,'report_artifact_in_own_inventory':False,
                'durability_at_assembly':store.durability(),'scope':{'author_assertions_not_automatically_verified':True,
                'full_analysis_complete':False,'malware_verdict':'not_issued','untrusted_content':True,
                'worker_termination_does_not_prove_guest_cleanup':True,'unexamined_scope_must_be_reported':True}}
            raw=json.dumps(value,sort_keys=True,allow_nan=False).encode()
            if len(raw)>store.max_blob:raise ValueError('report artifact capacity')
            digest=hashlib.sha256(raw).hexdigest()
            artifact=store.put_blob(sid,'report',io.BytesIO(raw),len(raw),digest)
            with store.db:
                store.db.execute('INSERT INTO analysis_reports VALUES (?,?,?,?,?)',(report_id,sid,digest,artifact['blob_id'],int(time.time())))
                store._event(sid,'report.assembled',{'report_id':report_id,'blob_id':artifact['blob_id'],'sha256':digest,'full_analysis_complete':False})
        return {**artifact,'report_id':report_id,'existing':False,'full_analysis_complete':False}
