"""Build-authored contracts; no hosted workflows, processes or payload execution."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from performance_policy import enabled,master,boundary,controller_origin,verify_parent
from dynamic_sessions import arguments,worker_token
from dynamic_scheduler import DynamicAllocator,policy_file
from session_controller import Controller

ENV={'ARTEX_PERFORMANCE_MODE':'true','GITHUB_REPOSITORY':'sgpt1906-ui/own_artex','GITHUB_ACTOR':'sgpt1906-ui','GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'123'}

class PerformancePolicyContracts(unittest.TestCase):
    def test_default_is_strict_and_owner_acceptance_is_required(self):
        with patch.dict(os.environ,{},clear=True):self.assertFalse(enabled())
        with patch.dict(os.environ,ENV,clear=True):self.assertTrue(enabled())
        for variable,value in (('GITHUB_ACTOR','other'),('GITHUB_REPOSITORY','other/repo'),('GITHUB_SHA','main')):
            with patch.dict(os.environ,{**ENV,variable:value},clear=True):
                with self.assertRaises(ValueError):enabled()
    def test_worker_publish_uses_real_evidence_upload_acknowledgement(self):
        import hashlib,io
        from types import SimpleNamespace
        from remote_dynamic_worker import Runtime
        from evidence_store import EvidenceStore
        with tempfile.TemporaryDirectory() as temporary:
            store=EvidenceStore(Path(temporary)/'evidence')
            sid=store.create(str(uuid.uuid4()),'static')['session_id']
            def request(action,*,raw,kind):
                self.assertEqual(action,'blob')
                return store.put_blob(sid,kind,io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
            runtime=object.__new__(Runtime);runtime.remote=SimpleNamespace(request=request)
            raw=b'\x89PNG\r\n\x1a\nOWNED-TEST'
            result=runtime.publish('screenshot',raw)
            self.assertEqual(result['kind'],'screenshot')
            metadata,path=store.blob(sid,result['blob_id'])
            self.assertEqual(metadata['sha256'],result['sha256']);self.assertEqual(path.read_bytes(),raw)
            store.db.close()

    def test_bot_requires_verified_running_owner_exact_source_parent(self):
        value={'id':123,'head_sha':'a'*40,'status':'in_progress','event':'workflow_dispatch','actor':{'login':'sgpt1906-ui'},'repository':{'full_name':'sgpt1906-ui/own_artex'},'path':'.github/workflows/lab-performance-e2e.yml'}
        self.assertTrue(verify_parent(value,'123','sgpt1906-ui/own_artex','a'*40))
        for key,bad in (('id',124),('head_sha','b'*40),('status','completed'),('event','push'),('actor',{'login':'other'}),('path','.github/workflows/other.yml'),('repository',{'full_name':'other/repo'})):
            with self.assertRaises(ValueError):verify_parent({**value,key:bad},'123','sgpt1906-ui/own_artex','a'*40)
        with patch.dict(os.environ,{**ENV,'GITHUB_ACTOR':'github-actions[bot]'},clear=True):
            with self.assertRaises(ValueError):enabled()
            os.environ['ARTEX_VERIFIED_OWNER_PARENT']='true'
            self.assertTrue(enabled())

    def test_roots_never_equal_profile_keys_and_all_roles_are_separated(self):
        seed='GENERATED-TEST-BOOTSTRAP-ONLY'*2
        values={master(seed,profile,run,sha) for profile in ('android-offline','android-network','windows-host') for run in ('123','124') for sha in ('a'*40,'b'*40)}
        self.assertEqual(len(values),12);self.assertNotIn(seed,values)
        for value in values:self.assertEqual(len(value),64)
        sid=str(uuid.uuid4());key=master(seed,'windows-host','123','a'*40)
        self.assertNotEqual(worker_token(key,sid,'windows-host'),key)
        self.assertEqual(len(boundary('a'*40)),64)
    def test_actual_worker_materializer_consumes_bootstrap_and_writes_only_scoped_config(self):
        from prepare_performance_worker import main
        from types import SimpleNamespace
        import sys
        seed='GENERATED-MATERIALIZER-SEED-ONLY'*2
        sid=str(uuid.uuid4())
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)/'fresh'
            argv=['prepare_performance_worker.py','--directory',str(directory),'--session-id',sid,'--profile','android-network','--controller-run-id','123','--expected-sha','a'*40]
            status={'Self':{'DNSName':'worker.owned.ts.net.'}}
            with patch.dict(os.environ,{**ENV,'GITHUB_SHA':'b'*40,'ARTEX_PERFORMANCE_BOOTSTRAP_SEED':seed},clear=True),patch.object(sys,'argv',argv),patch('prepare_performance_worker.GitHub._request',return_value=(200,{'id':123,'head_sha':'a'*40,'status':'in_progress','event':'workflow_dispatch','actor':{'login':'sgpt1906-ui'},'repository':{'full_name':'sgpt1906-ui/own_artex'},'path':'.github/workflows/lab-performance-e2e.yml'})),patch('prepare_performance_worker.subprocess.run',return_value=SimpleNamespace(stdout=json.dumps(status).encode())),patch('performance_policy.socket.gethostbyname',return_value='100.64.1.2'):
                main()
                self.assertNotIn('ARTEX_PERFORMANCE_BOOTSTRAP_SEED',os.environ)
                self.assertNotIn('ARTEX_DYNAMIC_WORKER_MASTER',os.environ)
                value=json.loads((directory/'worker.json').read_text())
                expected=worker_token(master(seed,'android-network','123','a'*40),sid,'android-network')
                self.assertEqual(value['token'],expected);self.assertEqual(value['profile'],'android-network');self.assertEqual(value['source_sha'],'a'*40)
                self.assertNotIn(seed,(directory/'worker.json').read_text())
                self.assertNotIn(master(seed,'android-network','123','a'*40),(directory/'worker.json').read_text())
                self.assertEqual((directory/'worker.json').stat().st_mode&0o777,0o600)

    def test_actual_overlay_and_allocator_materializers_connect_network_profiles(self):
        from types import SimpleNamespace
        from prepare_analysis_overlay import prepare as overlay
        from prepare_analysis_allocators import prepare as allocators
        seed='GENERATED-BOOTSTRAP-ONLY'*3
        env={**ENV,'GITHUB_REF_NAME':'arena/e83b5908-own-artex','ARTEX_DRIVE_RCLONE_CONFIG':'[generated]\ntype=local\n','ARTEX_SNAPSHOT_AGE_RECIPIENT':'age1'+'a'*50,'ARTEX_LAB_PAT':'GENERATED-EXPIRING-ACTIONS-TOKEN','ARTEX_PERFORMANCE_BOOTSTRAP_SEED':seed,'ARTEX_ALLOCATED_CONTROLLER_ORIGIN':'http://100.64.1.2:8793'}
        compose={'services':{'artex':{'volumes':[],'networks':{},'environment':{}},'tailscale':{'networks':{},'environment':{}}}}
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);state=root/'state';workspace=root/'workspace';state.mkdir();workspace.mkdir()
            runtime=root/'runtime';output=root/'compose.json'
            actual_stat=Path.stat
            # Keep filesystem ownership unchanged in unit tests; actual UID
            # materialization is independently exercised on disposable hosts.
            with patch.dict(os.environ,env,clear=True),patch('os.geteuid',return_value=0),patch('os.chown'),patch('os.fchown'),patch('prepare_analysis_overlay.subprocess.run',return_value=SimpleNamespace(stdout=json.dumps(compose).encode())):
                overlay(runtime,state,workspace,'fixed-compose.yml',output,enable_plans=True,worker_gateway='dynamic',dynamic_mode='network-both')
                resolved=json.loads(output.read_text());policy=json.loads((runtime/'dynamic-policy.json').read_text())
                self.assertEqual(policy['profiles'],['android-network','windows-host'])
                self.assertEqual(policy['operator_policy'],'disposable-performance')
                self.assertEqual(resolved['services']['tailscale']['environment']['TS_HOSTNAME'],'${TS_HOSTNAME:-artex}')
                self.assertIn('--enable-plan-engine',resolved['services']['lab-analysis']['command'])
                self.assertEqual(resolved['services']['lab-worker-gateway']['command'],['--mode','dynamic'])
                # allocator root check uses the actual bootstrap root identity;
                # mock just its stat result, not any payload or evidence path.
                info=actual_stat(runtime)
                with patch.object(Path,'stat',lambda path,*args,**kwargs: SimpleNamespace(st_uid=0,st_mode=info.st_mode) if path==runtime else actual_stat(path,*args,**kwargs)):
                    self.assertEqual(allocators(runtime,'none','network-both'),1)
                selected=json.loads((runtime/'dynamic-allocator/policy.json').read_text())
                keys=json.loads((runtime/'dynamic-allocator/master').read_text())
                self.assertEqual(selected['performance_parent_run_id'],'123')
                self.assertEqual(set(keys),{'android-network','windows-host'})
                for profile,key in keys.items():self.assertEqual(key,master(seed,profile,'123','a'*40))
                self.assertNotIn('ARTEX_PERFORMANCE_BOOTSTRAP_SEED',os.environ)
                self.assertNotIn(seed,output.read_text())
                self.assertNotIn('GENERATED-EXPIRING-ACTIONS-TOKEN',output.read_text())
                self.assertFalse(any('dynamic-allocator' in str(mount) for service in resolved['services'].values() for mount in service.get('volumes',[])))

    def test_origin_is_fixed_to_parent_tailnet_node_and_port(self):
        status={'Self':{'DNSName':'worker.owned.ts.net.'}}
        with patch('performance_policy.socket.gethostbyname',return_value='100.64.1.2') as resolver:
            self.assertEqual(controller_origin('123',status),'http://100.64.1.2:8793')
            resolver.assert_called_once_with('artex-p123-http.owned.ts.net')
        for value in ('127.0.0.1','8.8.8.8','::1'):
            with patch('performance_policy.socket.gethostbyname',return_value=value):
                with self.assertRaises(ValueError):controller_origin('123',status)

class NetworkAndroidContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.workspace=self.root/'workspace';self.workspace.mkdir()
        (self.workspace/'inert').write_bytes(b'FIXED NONEXECUTABLE TEST BYTES')
        self.controller=Controller(self.root/'state',self.workspace)
        self.sample=self.controller.samples.import_file(self.workspace,'inert')['sample_id']
    def tearDown(self):self.controller.evidence.db.close();self.temp.cleanup()
    def test_network_profile_is_separate_admitted_and_has_honest_contract(self):
        self.assertFalse(self.controller.dynamic.available('android-network'))
        path=self.root/'policy';path.write_text(json.dumps({'version':1,'source_sha':'a'*40,'reviewed_source_sha':'a'*40,'profiles':['android-network'],'windows_host_risk_accepted':False}));path.chmod(0o600)
        self.controller.dynamic.configure(path)
        contract=self.controller.dynamic.capabilities()['android-network']
        self.assertTrue(contract['admitted']);self.assertIn('host network',contract['network'])
        self.assertFalse(self.controller.dynamic.available('android-offline'))
        self.assertNotIn('dynamic.files',contract['fixed_methods'])
        for method,params in (('dynamic.file',{'relative_path':'a'}),('dynamic.tap',{'x':-1,'y':0}),('dynamic.key',{'key':'ESC'})):
            with self.assertRaises(ValueError):arguments(method,params,'android-network')
        plan=self.controller.plans.create(str(uuid.uuid4()),'android-network',self.sample)
        self.assertTrue(plan['static_baseline_plan_id'])
    def test_performance_allocator_uses_explicit_workflow_and_only_public_run_references(self):
        class GitHub:
            repository='sgpt1906-ui/own_artex'
        policy={'version':1,'enabled':True,'repository':GitHub.repository,'ref':'arena/e83b5908-own-artex','expected_sha':'a'*40,'profiles':['android-network'],'worker_ttl_seconds':3600,'performance_parent_run_id':'123'}
        path=self.root/'allocator-policy';path.write_text(json.dumps(policy));path.chmod(0o600)
        self.assertEqual(policy_file(path),policy)
        allocator=DynamicAllocator(self.controller.evidence,GitHub(),{'android-network':'b'*64},policy)
        sid=str(uuid.uuid4());values=allocator.dispatch_inputs(sid,'android-network')
        self.assertEqual(allocator.workflow('android-network'),'lab-performance-worker.yml')
        self.assertEqual(values['controller_run_id'],'123');self.assertEqual(values['confirm_performance_host'],'true')
        self.assertNotIn('b'*64,json.dumps(values));self.assertNotIn('token',json.dumps(values))
        del policy['performance_parent_run_id'];path.write_text(json.dumps(policy))
        with self.assertRaises(ValueError):policy_file(path)
    def test_reconciliation_matches_parent_source_in_title_after_dispatch_branch_advances(self):
        class GitHub:
            repository='sgpt1906-ui/own_artex'
        store=self.controller.evidence
        policy={'profiles':['android-network'],'expected_sha':'a'*40,'performance_parent_run_id':'123','worker_ttl_seconds':3600}
        allocator=DynamicAllocator(store,GitHub(),{'android-network':'b'*64},policy)
        sid=store.create(str(uuid.uuid4()),'android-network')['session_id']
        with store.db:store.db.execute('INSERT INTO dynamic_allocations(session,profile,state,created,updated) VALUES (?,?,?,?,?)',(sid,'android-network','dispatched',1,1))
        run={'id':37,'display_title':'Allocated private dynamic android-network '+sid+' '+'a'*40,'head_sha':'c'*40,'event':'workflow_dispatch','path':'.github/workflows/lab-performance-worker.yml','actor':{'login':'sgpt1906-ui'},'status':'in_progress'}
        self.assertEqual(allocator.reconcile(sid,[run]),{'state':'running','run_id':37})
        invalid={**run,'display_title':'Allocated private dynamic android-network '+sid+' '+'d'*40}
        result=allocator.reconcile(sid,[invalid]);self.assertFalse(result['remote_run_visible'])

    def test_network_namespace_is_explicit_and_offline_is_unchanged_in_source(self):
        source=Path(__file__).with_name('android_isolated_runtime.py').read_text()
        self.assertIn("if not self.network and interfaces!={'lo'}",source)
        self.assertIn("args[2:2]=['--share-net']",source)
        self.assertIn("if network:",source)
        self.assertIn("policy.get('network_mode','offline')",source)

if __name__=='__main__':unittest.main()
