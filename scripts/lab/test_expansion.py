"""Coverage for the formerly build-only expansion. Harmless bytes/fake dispatch only."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid
import zipfile

from analysis_plans import derived
from broker import DispatchUncertain,Rejected
from evidence_restore import restore
from evidence_store import EvidenceStore
from extension_registry import validate
from plan_static_tools import identity as tool_identity
from quiesce_analysis import reserve as shutdown_reserve
from session_controller import Controller,handler
from static_scheduler import StaticAllocator
from static_tool_jobs import ToolJobs
from static_worker import analyze
from tool_worker_protocol import token
from transport import BoundedServer
from trusted_services import Lease,status
from worker_gateway import route


def uid():return str(uuid.uuid4())
IMAGE='ghcr.io/example/fixture@sha256:'+'a'*64
MASTER='independent-static-master-'+'x'*64
SHA='b'*40

class FakeGitHub:
    repository='owner/fixture';ref='reviewed'
    def __init__(self):self.calls=[];self.runs=[];self.failure=None
    def _request(self,method,path,payload=None):
        self.calls.append((method,path,payload))
        if self.failure:raise self.failure
        if method=='GET':return 200,{'workflow_runs':self.runs}
        return 204,None
    def cancel(self,run):self.calls.append(('cancel',run,None))

class Expansion(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.workspace=self.root/'workspace';self.workspace.mkdir()
        self.controller=Controller(self.root/'state',self.workspace);self.store=self.controller.evidence
        self.sample=self.import_bytes(b'HARMLESS HTTP literal http://example.invalid/ '+b'a\0b\0c\0d\0e\0f\0g\0')
        self.sid=self.store.create(uid(),'static',self.sample['sample_id'])['session_id']
        self.github=FakeGitHub();self.policy={'version':1,'enabled':True,'repository':'owner/fixture','ref':'reviewed','expected_sha':SHA,'image_ref':IMAGE,'worker_ttl_seconds':3600}
        self.allocator=StaticAllocator(self.store,self.github,MASTER,self.policy)
    def tearDown(self):self.store.db.close();self.temp.cleanup()
    def import_bytes(self,raw):
        name=uid();(self.workspace/name).write_bytes(raw)
        value=self.controller.samples.import_file(self.workspace,name);self.controller.inventory.record(value);return value
    def job(self,tool='yara'):
        job_id=uid();self.controller.tool_jobs.enqueue(self.sid,job_id,tool);return job_id
    def allocated(self):
        job_id=self.job();self.allocator.reserve(job_id);return job_id
    def report(self,job_id):
        return {'schema_version':1,'tool':'yara','tool_version':'fixture-v1','sha256':self.sample['sha256'],'length':self.sample['length'],'result':{'matches':[]},
            'scope':{'sample_execution':False,'full_analysis_complete':False,'untrusted':True},
            'provenance':{'job_id':job_id,'sample_id':self.sample['sample_id'],'worker_image_ref':IMAGE,'worker_image_id':'sha256:'+'c'*64,'untrusted':True}}
    def base_report(self,sid,sample):
        _,path=self.controller.samples.item(sample['sample_id']);value=analyze(path)
        raw=json.dumps(value,sort_keys=True).encode();artifact=self.store.put_blob(sid,'report',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        self.store.event(sid,'report',{'evidence':artifact})
        with self.store.db:self.store.db.execute("UPDATE sessions SET state='finished' WHERE id=?",(sid,))
        return artifact
    def test_job_identity_retries_and_collision(self):
        job_id=self.job();first=self.controller.tool_jobs.get(self.sid,job_id)
        self.assertEqual(first,self.controller.tool_jobs.enqueue(self.sid,job_id,'yara'))
        with self.assertRaises(ValueError):self.controller.tool_jobs.enqueue(self.sid,job_id,'lief')
    def test_only_fixed_static_tools(self):
        for tool in ('shell','python','static.yara','wget','apk.install',''):
            with self.subTest(tool=tool),self.assertRaises(ValueError):self.job(tool)
    def test_fixture_cannot_enqueue_parser(self):
        sid=self.store.create(uid(),'android-fixture')['session_id']
        with self.assertRaises(ValueError):self.controller.tool_jobs.enqueue(sid,uid(),'yara')
    def test_cancel_queued_no_worker_claim(self):
        job_id=self.job();self.controller.tool_jobs.cancel(self.sid,job_id,'queued')
        self.assertIsNone(self.controller.tool_jobs.claim())
    def test_cancel_expected_state(self):
        job_id=self.job()
        with self.assertRaises(ValueError):self.controller.tool_jobs.cancel(self.sid,job_id,'running')
    def test_remote_reservation_cannot_dispatch_twice(self):
        job_id=self.job()
        with ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(lambda _:self.allocator.reserve(job_id),range(16)))
        self.assertEqual(sum(call[0]=='POST' for call in self.github.calls),1)
        self.assertEqual(self.controller.tool_jobs.get(self.sid,job_id)['state'],'allocated')
    def test_uncertain_dispatch_is_not_repeated(self):
        job_id=self.job();self.github.failure=DispatchUncertain()
        self.assertEqual(self.allocator.reserve(job_id)['state'],'uncertain');self.allocator.reserve(job_id)
        self.assertEqual(len(self.github.calls),1)
    def test_rejected_dispatch_revokes_key_and_fails(self):
        job_id=self.job();self.github.failure=Rejected('fixture rejection')
        self.allocator.reserve(job_id)
        self.assertEqual(self.controller.tool_jobs.get(self.sid,job_id)['state'],'failed')
        self.assertFalse(self.controller.tool_workers.authorize(job_id,'Bearer '+token(MASTER,job_id)))
    def test_worker_key_scoped_to_one_job(self):
        job_id=self.allocated();other=self.allocated();credential='Bearer '+token(MASTER,job_id)
        self.assertTrue(self.controller.tool_workers.authorize(job_id,credential));self.assertFalse(self.controller.tool_workers.authorize(other,credential))
        self.assertNotEqual(token(MASTER,job_id),token('other-independent-'+'y'*64,job_id))
    def test_worker_read_chunk_hash_and_cancellation(self):
        job_id=self.allocated();value=self.controller.tool_workers.read(job_id,0)
        self.assertEqual(hashlib.sha256(base64.b64decode(value['base64'])).hexdigest(),self.sample['sha256'])
        self.controller.tool_jobs.cancel(self.sid,job_id,'allocated')
        self.assertTrue(self.controller.tool_workers.heartbeat(job_id)['stop'])
        with self.assertRaises(ValueError):self.controller.tool_workers.read(job_id,0)
    def test_completion_before_heartbeat(self):
        job_id=self.allocated();value=self.controller.tool_workers.complete(job_id,self.report(job_id))
        self.assertEqual(value['state'],'succeeded')
    def test_completion_idempotence_under_concurrency(self):
        job_id=self.allocated();report=self.report(job_id)
        with ThreadPoolExecutor(max_workers=8) as pool:results=list(pool.map(lambda _:self.controller.tool_workers.complete(job_id,report),range(16)))
        self.assertEqual(len({result['blob_id'] for result in results}),1)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM blobs WHERE session=?',(self.sid,)).fetchone()[0],1)
    def test_completion_rejects_image_or_sample_conflict(self):
        for field in ('sha256','image'):
            job_id=self.allocated();report=self.report(job_id)
            if field=='sha256':report['sha256']='d'*64
            else:report['provenance']['worker_image_ref']='ghcr.io/example/other@sha256:'+'d'*64
            with self.subTest(field=field),self.assertRaises(ValueError):self.controller.tool_workers.complete(job_id,report)
    def test_completion_after_cancellation_is_not_success(self):
        job_id=self.allocated();self.controller.tool_jobs.cancel(self.sid,job_id,'allocated')
        value=self.controller.tool_workers.complete(job_id,self.report(job_id));self.assertEqual(value['state'],'cancelled')
    def test_running_remote_claim_survives_local_consumer_recovery(self):
        job_id=self.allocated();self.controller.tool_workers.heartbeat(job_id);ToolJobs(self.store,recover=True)
        self.assertEqual(self.controller.tool_jobs.get(self.sid,job_id)['state'],'running')
    def test_running_local_claim_becomes_ambiguous_on_recovery(self):
        job_id=self.job();self.controller.tool_jobs.claim();ToolJobs(self.store,recover=True)
        self.assertEqual(self.controller.tool_jobs.get(self.sid,job_id)['state'],'ambiguous')
    def test_expired_authority_blocks_without_replay(self):
        job_id=self.allocated()
        with self.store.db:self.store.db.execute('UPDATE tool_worker_keys SET expires=? WHERE job=?',(int(time.time())-1,job_id))
        self.allocator.expire_keys();self.assertEqual(self.controller.tool_jobs.get(self.sid,job_id)['state'],'ambiguous')
        self.assertFalse(self.controller.tool_workers.authorize(job_id,'Bearer '+token(MASTER,job_id)))
    def remote_run(self,job_id,**changes):
        return {'id':123,'display_title':'Allocated private static '+job_id,'head_sha':SHA,'event':'workflow_dispatch','path':'.github/workflows/lab-allocated-static.yml','actor':{'login':'owner'},'status':'in_progress',**changes}
    def test_remote_run_identity_and_duplicate_rejection(self):
        job_id=self.allocated();self.github.runs=[self.remote_run(job_id,head_sha='0'*40)]
        self.assertIsNone(self.allocator.reconcile(job_id)['run_id'])
        self.github.runs=[self.remote_run(job_id)]*2
        with self.assertRaises(ValueError):self.allocator.reconcile(job_id)
    def test_completed_remote_without_report_is_ambiguous(self):
        job_id=self.allocated();self.github.runs=[self.remote_run(job_id,status='completed')]
        self.allocator.reconcile(job_id);self.assertEqual(self.controller.tool_jobs.get(self.sid,job_id)['state'],'ambiguous')
    def test_cancel_remote_only_once(self):
        job_id=self.allocated();self.controller.tool_jobs.cancel(self.sid,job_id,'allocated')
        self.github.runs=[self.remote_run(job_id)];self.allocator.reconcile(job_id);self.allocator.reconcile(job_id)
        self.assertEqual(sum(call[0]=='cancel' for call in self.github.calls),1)
    def test_one_run_inventory_per_tick(self):
        for _ in range(4):self.allocated()
        self.github.calls=[];self.allocator.tick()
        self.assertEqual(sum(call[0]=='GET' for call in self.github.calls),1)
    def test_findings_source_binding_and_immutable_identity(self):
        job_id=self.allocated();artifact=self.controller.tool_workers.complete(job_id,self.report(job_id))
        body={'category':'static_indicator','certainty':'observed','title':'Fixture static indicator','detail':'No execution claim','blob_ids':[artifact['blob_id']],'operation_ids':[]}
        finding=uid();first=self.controller.findings.put(self.sid,finding,body)
        self.assertEqual(first['sha256'],self.controller.findings.put(self.sid,finding,body)['sha256'])
        with self.assertRaises(ValueError):self.controller.findings.put(self.sid,finding,{**body,'detail':'changed'})
        other=self.store.create(uid(),'static',self.sample['sample_id'])['session_id']
        with self.assertRaises(ValueError):self.controller.findings.put(other,uid(),body)
    def test_finalize_includes_exact_finding_and_recovers_same_snapshot(self):
        body={'category':'limitation','certainty':'unverified','title':'Owned fixture only','detail':'No execution proof','blob_ids':[],'operation_ids':[]}
        finding=uid();report=uid()
        first=self.controller.findings.finalize(self.sid,finding,body,report)
        second=self.controller.findings.finalize(self.sid,finding,body,report)
        self.assertEqual(first['report']['blob_id'],second['report']['blob_id'])
        self.assertTrue(second['snapshot_includes_finding']);self.assertFalse(second['atomic'])
        self.assertTrue(second['finding']['existing'])
    def test_finalize_partial_report_failure_keeps_finding_and_recovers(self):
        body={'category':'limitation','certainty':'unverified','title':'Owned fixture','detail':'Partial writes are explicit','blob_ids':[],'operation_ids':[]}
        finding=uid();report=uid()
        with patch.object(self.controller.findings,'report',side_effect=ValueError('injected quota')):
            with self.assertRaises(ValueError):self.controller.findings.finalize(self.sid,finding,body,report)
        result=self.controller.findings.finalize(self.sid,finding,body,report)
        self.assertTrue(result['finding']['existing']);self.assertTrue(result['snapshot_includes_finding'])
    def test_finalize_cannot_rewrite_or_claim_an_older_report_includes_new_finding(self):
        body={'category':'limitation','certainty':'unverified','title':'Owned fixture','detail':'Immutable snapshot','blob_ids':[],'operation_ids':[]}
        report=uid();original=self.controller.findings.report(self.sid,report)
        with self.assertRaises(ValueError):self.controller.findings.finalize(self.sid,uid(),body,report)
        self.assertEqual(self.controller.findings.report(self.sid,report)['blob_id'],original['blob_id'])

    def test_observed_assertion_requires_evidence(self):
        body={'category':'risk','certainty':'observed','title':'Fixture','detail':'fixture','blob_ids':[],'operation_ids':[]}
        with self.assertRaises(ValueError):self.controller.findings.put(self.sid,uid(),body)
    def test_report_retry_and_recovery_inventory(self):
        job_id=self.allocated();self.controller.tool_workers.complete(job_id,self.report(job_id))
        report_id=uid();first=self.controller.findings.report(self.sid,report_id);second=self.controller.findings.report(self.sid,report_id)
        self.assertEqual(first['blob_id'],second['blob_id']);self.assertTrue(second['existing'])
        value=json.loads(self.store.blob(self.sid,first['blob_id'])[1].read_bytes())
        self.assertFalse(value['scope']['full_analysis_complete']);self.assertEqual(value['supplemental_tools'][0]['job_id'],job_id)
        self.assertEqual(self.controller.findings.reports(self.sid)['reports'][0]['report_id'],report_id)
    def test_static_recipe_resubmission_has_stable_step_jobs(self):
        body={'description':'Fixture composition','profile':'static','steps':['static.yara','static.lief']}
        self.controller.registry.put(self.sid,'fixture-recipe','recipe',body,0);batch=uid()
        first=self.controller.registry.invoke(self.controller,self.sid,'fixture-recipe',1,batch)
        second=self.controller.registry.invoke(self.controller,self.sid,'fixture-recipe',1,batch)
        self.assertEqual([j['job_id'] for j in first['jobs']],[j['job_id'] for j in second['jobs']]);self.assertFalse(first['atomic'])
    def test_recipe_cannot_add_infrastructure_authority(self):
        for step in ('shell','static.pip','apk.install','fixture.shell'):
            with self.subTest(step=step),self.assertRaises(ValueError):validate('recipe',{'description':'fixture','profile':'static','steps':[step]})
    def test_plan_freezes_policy_and_waits_for_tools(self):
        self.controller.static_plan_tools_enabled=True;plan=self.controller.plans.create(uid(),'static',self.sample['sample_id'])
        self.base_report(plan['session_id'],self.sample);self.controller.static_plan_tools_enabled=False
        current=self.controller.plans.advance(plan['plan_id']);self.assertEqual(current['state'],'waiting_tools')
        job_id=tool_identity(plan['plan_id'],'yara');job=self.controller.tool_jobs.claim()
        self.assertEqual(job['job_id'],job_id);self.controller.tool_jobs.finish(plan['session_id'],job_id,error='worker_failed')
        result=self.controller.plans.advance(plan['plan_id']);self.assertEqual(result['state'],'finished');self.assertIsNotNone(result['final_report'])
    def test_old_plan_is_not_silently_enriched(self):
        plan=self.controller.plans.create(uid(),'static',self.sample['sample_id']);self.controller.static_plan_tools_enabled=True
        self.base_report(plan['session_id'],self.sample)
        self.assertEqual(self.controller.plans.advance(plan['plan_id'])['state'],'finished')
        self.assertEqual(self.controller.tool_jobs.catalog(plan['session_id'])['jobs'],[])
    def test_blocked_plan_can_be_cancelled(self):
        self.controller.static_plan_tools_enabled=True;plan=self.controller.plans.create(uid(),'static',self.sample['sample_id'])
        self.base_report(plan['session_id'],self.sample);self.controller.plans.advance(plan['plan_id']);job=self.controller.tool_jobs.claim()
        with self.store.db:self.store.db.execute("UPDATE static_tool_jobs SET state='ambiguous' WHERE id=?",(job['job_id'],))
        plan=self.controller.plans.advance(plan['plan_id']);self.assertEqual(plan['state'],'blocked')
        self.assertEqual(self.controller.plans.cancel(plan['plan_id'],plan['revision'])['state'],'cancelled')
    def archive(self):
        snapshot=self.root/uid();manifest=self.store.checkpoint(snapshot);path=self.root/(uid()+'.tar')
        with tarfile.open(path,'w') as archive:
            archive.add(snapshot,arcname='index')
            for row in manifest['blobs']:archive.add(self.store.blobs/row['id'],arcname='blobs/'+row['id'])
            for sample in self.controller.samples.root.iterdir():
                if sample.name.startswith('.'):continue
                for child in sample.iterdir():archive.add(child,arcname='samples/'+sample.name+'/'+child.name)
        return path,manifest
    def test_restore_cursor_mismatch_never_installs_state(self):
        archive,manifest=self.archive();destination=self.root/'restore'
        with self.assertRaises(ValueError):restore(archive,destination,expected_sequence=manifest['sequence']+1)
        self.assertFalse(destination.exists())
    def test_restore_revokes_remote_keys_and_claims(self):
        job_id=self.allocated();self.controller.tool_workers.heartbeat(job_id);archive,manifest=self.archive()
        restore(archive,self.root/'restore',expected_sequence=manifest['sequence']);restored=EvidenceStore(self.root/'restore/evidence')
        try:
            self.assertEqual(restored.db.execute('SELECT count(*) FROM tool_worker_keys').fetchone()[0],0)
            self.assertEqual(restored.db.execute('SELECT state FROM tool_allocations WHERE job=?',(job_id,)).fetchone()[0],'restored_blocked')
            self.assertEqual(restored.db.execute('SELECT state FROM static_tool_jobs WHERE id=?',(job_id,)).fetchone()[0],'ambiguous')
        finally:restored.db.close()
    def test_restore_rejects_semantically_invalid_journal(self):
        with self.store.db:self.store.db.execute("UPDATE sessions SET task_id='not-an-opaque-id' WHERE id=?",(self.sid,))
        archive,_=self.archive();destination=self.root/'restore-invalid-core'
        with self.assertRaises(ValueError):restore(archive,destination)
        self.assertFalse(destination.exists())
    def test_restore_rejects_executable_schema(self):
        with self.store.db:self.store.db.execute('CREATE TRIGGER unexpected AFTER DELETE ON worker_keys BEGIN SELECT 1; END')
        archive,_=self.archive();destination=self.root/'restore-trigger'
        with self.assertRaises(ValueError):restore(archive,destination)
        self.assertFalse(destination.exists())
    def test_service_lease_is_not_guest_readiness(self):
        lease=Lease(self.store,'static-allocator',['remote-static-toolbox']).start()
        try:self.assertTrue(status(self.store)['static-allocator']['host_service_active']);self.assertFalse(status(self.store)['static-allocator']['containment_verified'])
        finally:lease.close()
        self.assertFalse(status(self.store)['static-allocator']['host_service_active'])
    def test_shutdown_revokes_and_reserves_once(self):
        job_id=self.allocated();self.github.runs=[self.remote_run(job_id)];self.allocator.reconcile(job_id)
        pending,incomplete=shutdown_reserve(self.store);self.assertEqual(len(pending),1);self.assertFalse(incomplete)
        self.assertFalse(self.controller.tool_workers.authorize(job_id,'Bearer '+token(MASTER,job_id)))
        self.assertEqual(shutdown_reserve(self.store)[0],[])
    def test_static_utf16_and_zip_duplicate_scope(self):
        _,path=self.controller.samples.item(self.sample['sample_id']);value=analyze(path)
        self.assertIn('utf-16le',{row['encoding'] for row in value['strings']})
        archive=io.BytesIO()
        with zipfile.ZipFile(archive,'w') as zipped:
            zipped.writestr('AndroidManifest.xml',b'fixture');zipped.writestr('AndroidManifest.xml',b'duplicate fixture')
        sample=self.import_bytes(archive.getvalue());_,path=self.controller.samples.item(sample['sample_id']);value=analyze(path)
        self.assertEqual(value['content']['apk']['manifest']['status'],'ambiguous_duplicate_entry_not_decoded')

class GatewayPolicy(unittest.TestCase):
    def test_fixed_worker_paths(self):
        identity=uid();self.assertEqual(route('POST','/v1/tool-worker/'+identity+'/read','static'),65536)
        self.assertEqual(route('PUT','/v1/worker/'+identity+'/blob/screenshot','fixture'),32*1024**2)
    def test_caller_escape_framing_and_cross_profile_paths(self):
        identity=uid()
        for method,path,mode in [('POST','/v1/capabilities','both'),('PUT','/v1/samples/upload','both'),('POST','/v1/worker/'+identity+'/claim','static'),('POST','/v1/tool-worker/'+identity+'/read','fixture'),('POST','/v1/tool-worker/'+identity+'/read?x=1','both'),('POST','/v1/tool-worker/'+identity+'%2f/read','both')]:
            with self.subTest(path=path,mode=mode),self.assertRaises(ValueError):route(method,path,mode)

if __name__=='__main__':unittest.main()
