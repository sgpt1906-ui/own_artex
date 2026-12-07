"""Authored during build-only phase; do not execute until full build is over.

Inert bytes and mocked dispatch only. Passing these contracts cannot validate
Windows token APIs, emulator boundaries, hosted allocation or actual UI access.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from dynamic_scheduler import DynamicAllocator
from dynamic_sessions import arguments,worker_token
from session_controller import Controller
from worker_gateway import route


def identity():return str(uuid.uuid4())


class FakeGitHub:
    repository='fixture-owner/fixture-repository'
    def __init__(self):self.calls=[];self.cancelled=[];self.uncertain=False
    def _request(self,method,path,body=None):
        self.calls.append((method,path,body))
        if self.uncertain:raise TimeoutError('injected dispatch uncertainty')
        return 204,None
    def cancel(self,run_id):self.cancelled.append(run_id)


class SubmittedDynamicContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.workspace=self.root/'workspace';self.workspace.mkdir()
        (self.workspace/'inert').write_bytes(b'INERT BYTES; NO EXECUTABLE CONTENT')
        self.controller=Controller(self.root/'state',self.workspace);self.store=self.controller.evidence
        self.sample=self.controller.samples.import_file(self.workspace,'inert')['sample_id']
        self.sha='a'*40;self.github=FakeGitHub();self.masters={'android-offline':'a'*64,'windows-host':'b'*64}
        self.policy={'version':1,'enabled':True,'repository':self.github.repository,'ref':'fixed-branch',
                     'expected_sha':self.sha,'profiles':list(self.masters),'worker_ttl_seconds':3600}
    def tearDown(self):self.store.db.close();self.temp.cleanup()
    def admit(self,profiles=None,risk=True):
        path=self.root/'admission.json'
        path.write_text(json.dumps({'version':1,'source_sha':self.sha,'reviewed_source_sha':self.sha,
            'profiles':profiles or list(self.masters),'windows_host_risk_accepted':risk}))
        path.chmod(0o600);self.controller.dynamic.configure(path)
    def reserve(self,profile='android-offline'):
        return self.controller.session_requests.reserve(identity(),identity(),profile,self.sample)['session_id']
    def allocator(self):
        for (sid,) in self.store.db.execute("SELECT id FROM sessions WHERE state='requested' AND profile IN ('android-offline','windows-host')").fetchall():
            if not self.store.db.execute('SELECT 1 FROM operations WHERE session=?',(sid,)).fetchone():
                self.controller.submit(sid,identity(),'dynamic.prepare',{})
        return DynamicAllocator(self.store,self.github,self.masters,self.policy)
    def test_disabled_by_default(self):
        self.assertFalse(self.controller.dynamic.enabled_profiles)
        for profile in self.masters:
            with self.assertRaises(ValueError):self.reserve(profile)
    def test_capability_contract_separates_admission_boundary_and_network(self):
        value=self.controller.dynamic.capabilities()
        self.assertFalse(value['windows-host']['admitted']);self.assertFalse(value['windows-host']['containment_verified'])
        self.assertIn('unisolated',value['windows-host']['execution_boundary'])
        self.assertNotIn('dynamic.file',value['android-offline']['fixed_methods'])
        self.assertEqual(value['windows-host']['fixed_methods']['dynamic.file'],['relative_path'])
        self.assertTrue(value['android-offline']['plans_include_same_sample_static_prerequisite'])
    def test_windows_requires_explicit_risk_acceptance(self):
        with self.assertRaises(ValueError):self.admit(risk=False)
        self.assertFalse(self.controller.dynamic.enabled_profiles)
    def test_broad_policy_permissions_are_rejected(self):
        self.admit();path=self.root/'admission.json';path.chmod(0o644)
        with self.assertRaises(ValueError):self.controller.dynamic.configure(path)
    def test_master_derivation_is_both_profile_and_session_scoped(self):
        sid=identity();other=identity();master='m'*64
        tokens={worker_token(master,sid,'android-offline'),worker_token(master,sid,'windows-host'),worker_token(master,other,'android-offline')}
        self.assertEqual(len(tokens),3)
    def test_fixed_action_validation(self):
        for method,params,profile in [('dynamic.shell',{},'windows-host'),('dynamic.file',{'relative_path':'../secret'},'windows-host'),
            ('dynamic.files',{},'android-offline'),('dynamic.key',{'key':'ESC'},'android-offline'),('dynamic.text',{'text':'a\x00b'},'windows-host')]:
            with self.subTest(method=method),self.assertRaises(ValueError):arguments(method,params,profile)
        arguments('dynamic.text',{'text':'literal $() ; data'},'windows-host')
    def test_uncertain_dispatch_is_not_repeated(self):
        self.admit();sid=self.reserve();allocator=self.allocator();self.github.uncertain=True
        self.assertEqual(allocator.reserve(sid)['state'],'uncertain')
        allocator.reserve(sid)
        self.assertEqual(len(self.github.calls),1)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM dynamic_worker_keys').fetchone()[0],1)
    def test_worker_cannot_use_another_profile_or_session_token(self):
        self.admit();sid=self.reserve();allocator=self.allocator();allocator.reserve(sid)
        token=worker_token(self.masters['android-offline'],sid,'android-offline')
        self.assertTrue(self.controller.dynamic.authorize(sid,'Bearer '+token))
        self.assertFalse(self.controller.dynamic.authorize(identity(),'Bearer '+token))
        wrong=worker_token(self.masters['windows-host'],sid,'windows-host')
        self.assertFalse(self.controller.dynamic.authorize(sid,'Bearer '+wrong))
        with self.store.db:self.store.db.execute('UPDATE dynamic_worker_keys SET expires=?',(int(time.time())-1,))
        self.assertFalse(self.controller.dynamic.authorize(sid,'Bearer '+token))
    def test_macro_retry_is_one_ordered_sequence(self):
        self.admit();sid=self.reserve();batch=identity()
        steps=['dynamic.prepare','dynamic.launch','dynamic.observe','dynamic.screen','dynamic.logs','dynamic.stop']
        first=self.controller.batch(sid,batch,steps);second=self.controller.batch(sid,batch,steps)
        self.assertEqual(first['operation_ids'],second['operation_ids']);self.assertTrue(second['existing'])
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM operations').fetchone()[0],6)
        with self.assertRaises(ValueError):self.controller.batch(sid,identity(),['dynamic.stop','dynamic.launch'])
    def test_claim_is_never_replayed(self):
        self.admit();sid=self.reserve();op=identity();self.controller.submit(sid,op,'dynamic.prepare',{})
        self.assertEqual(self.controller.claim(sid)['operation']['operation_id'],op)
        self.assertTrue(self.controller.claim(sid)['blocked'])
    def test_completion_checks_session_bound_artifacts(self):
        self.admit();sid=self.reserve();other=self.reserve();raw=b'private inert log'
        artifact=self.store.put_blob(other,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        op=identity();self.controller.submit(sid,op,'dynamic.prepare',{});self.controller.claim(sid)
        with self.assertRaises(ValueError):self.controller.dynamic.complete(sid,op,'succeeded',{'evidence':[artifact]})
        self.assertEqual(self.controller.operation(sid,op)['state'],'running')
    def test_complete_fixed_baseline_has_honest_report(self):
        self.admit();plan=self.controller.plans.create(identity(),'windows-host',self.sample)
        plan=self.controller.plans.advance(plan['plan_id']);sid=plan['session_id']
        self.assertEqual(plan['state'],'waiting_static_baseline')
        baseline=self.controller.plans.get(plan['static_baseline_plan_id'])
        with self.store.db:
            self.store.db.execute("UPDATE sessions SET state='finished' WHERE id=?",(baseline['session_id'],))
            self.store.db.execute("UPDATE analysis_plans SET state='finished' WHERE id=?",(baseline['plan_id'],))
        plan=self.controller.plans.advance(plan['plan_id'])
        while True:
            claim=self.controller.claim(sid);operation=claim.get('operation')
            if not operation:break
            self.controller.dynamic.complete(sid,operation['operation_id'],'succeeded',{'evidence':[],'worker_assertion':True})
        self.assertEqual(self.store.session(sid)['state'],'finished')
        plan=self.controller.plans.advance(plan['plan_id'])
        self.assertEqual(plan['state'],'finished');self.assertFalse(plan['full_analysis_complete'])
        self.assertIsNotNone(plan['final_report'])
    def test_quiesce_revokes_dynamic_authority_and_reserves_exact_run_cancel(self):
        from quiesce_analysis import reserve
        self.admit();sid=self.reserve();allocator=self.allocator();allocator.reserve(sid)
        with self.store.db:self.store.db.execute('UPDATE dynamic_allocations SET run_id=123 WHERE session=?',(sid,))
        pending,incomplete=reserve(self.store)
        self.assertFalse(incomplete);self.assertIn(('dynamic_allocations','session',sid,123,'dynamic-allocator'),pending)
        self.assertEqual(self.store.db.execute('SELECT revoked FROM dynamic_worker_keys').fetchone()[0],1)
    def test_dynamic_recipe_cannot_cross_profiles_or_grant_admission(self):
        self.admit();sid=self.reserve('android-offline');other=self.reserve('windows-host')
        body={'description':'fixed inert contract','profile':'android-offline','steps':['dynamic.prepare','dynamic.screen','dynamic.stop']}
        self.controller.registry.put(sid,'offline-fixed-contract','recipe',body,0)
        with self.assertRaises(ValueError):self.controller.registry.invoke(self.controller,other,'offline-fixed-contract',1,identity())
        self.controller.dynamic.enabled_profiles=frozenset()
        with self.assertRaises(ValueError):self.controller.registry.invoke(self.controller,sid,'offline-fixed-contract',1,identity())
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM operations').fetchone()[0],0)
    def test_parent_cancellation_cancels_linked_static_prerequisite(self):
        self.admit();plan=self.controller.plans.create(identity(),'android-offline',self.sample)
        plan=self.controller.plans.advance(plan['plan_id'])
        baseline=self.controller.plans.get(plan['static_baseline_plan_id'])
        self.controller.plans.cancel(plan['plan_id'],plan['revision'])
        self.assertEqual(self.controller.plans.get(baseline['plan_id'])['state'],'cancelled')
        self.assertEqual(self.store.session(baseline['session_id'])['state'],'cancelled')
    def test_evidence_quota_cannot_block_bounded_terminal_stop_journal(self):
        self.admit();sid=self.reserve();self.controller.submit(sid,identity(),'dynamic.prepare',{})
        before=self.store.durability()['local_sequence']
        with patch.object(self.store,'_capacity',side_effect=ValueError('quota exceeded')):
            cancelled=self.store.transition(sid,'cancelled',0)
        self.assertEqual(cancelled['state'],'cancelled')
        self.assertGreater(self.store.durability()['local_sequence'],before)
        self.assertEqual(self.store.db.execute('SELECT state FROM operations WHERE session=?',(sid,)).fetchone()[0],'cancelled')
    def test_parent_stop_precedes_auxiliary_report_failure(self):
        self.admit();plan=self.controller.plans.create(identity(),'android-offline',self.sample)
        plan=self.controller.plans.advance(plan['plan_id'])
        with patch.object(self.controller.findings,'report',side_effect=ValueError('injected report failure')):
            with self.assertRaises(ValueError):self.controller.plans.cancel(plan['plan_id'],plan['revision'])
        self.assertEqual(self.store.session(plan['session_id'])['state'],'cancelled')
        baseline=self.controller.plans.get(plan['static_baseline_plan_id'])
        self.assertEqual(self.store.session(baseline['session_id'])['state'],'cancelled')
    def test_plan_keyset_walk_can_reach_children_newer_than_first_page(self):
        self.admit()
        parents=[self.controller.plans.create(identity(),'android-offline',self.sample) for _ in range(101)]
        self.controller.plans.tick();self.controller.plans.tick()
        self.assertIsNotNone(self.controller.plans.get(parents[-1]['plan_id'])['static_baseline_plan_id'])
        self.assertEqual(self.controller.plans.get(parents[-1]['plan_id'])['state'],'waiting_static_baseline')
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM analysis_plans').fetchone()[0],202)
    def test_android_local_evidence_deduplicates_and_bounds_unique_bytes(self):
        from android_isolated_runtime import OfflineAndroid
        runtime=object.__new__(OfflineAndroid);runtime.root=self.root;runtime.files=self.root/'artifacts';runtime.files.mkdir()
        runtime.evidence_cache={};runtime.evidence_bytes=0
        first=runtime.artifact('log',b'owned inert log');second=runtime.artifact('log',b'owned inert log')
        self.assertEqual(first['file_id'],second['file_id'])
        self.assertEqual(runtime.evidence_bytes,len(b'owned inert log'))
        runtime.evidence_bytes=512*1024**2
        with self.assertRaises(ValueError):runtime.artifact('log',b'different inert log')
    def test_dynamic_gateway_cannot_reach_caller_or_infrastructure_routes(self):
        sid=identity()
        self.assertEqual(route('POST','/v1/dynamic-worker/'+sid+'/claim','dynamic'),65536)
        for path in ('/v1/sessions/'+sid+'/submit','/v1/dynamic-worker/'+sid+'/provision','/v1/dynamic-worker/'+sid+'/read?token=x'):
            with self.subTest(path=path),self.assertRaises(ValueError):route('POST',path,'dynamic')
        with self.assertRaises(ValueError):route('POST','/v1/dynamic-worker/'+sid+'/claim','static')


if __name__=='__main__':unittest.main()
