"""Private controller integration coverage; generated harmless data only."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid

from evidence_store import EvidenceStore
from evidence_restore import restore, allowed
from session_controller import Controller, handler
from transport import BoundedServer
from analysis_mcp import AnalysisClient, handle, TOOLS
from provision_analysis import provision_worker


def identity(): return str(uuid.uuid4())


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.workspace=self.root/'workspace'; self.workspace.mkdir()
        self.controller=Controller(self.root/'state',self.workspace)
        self.store=self.controller.evidence
        self.session=self.store.create(identity(),'android-fixture')
        self.sid=self.session['session_id']
    def tearDown(self):
        self.store.db.close(); self.temp.cleanup()
    def test_finding_tool_schema_exposes_exact_body_contract(self):
        body=next(tool for tool in TOOLS if tool['name']=='analysis_finding_put')['inputSchema']['properties']['body']
        self.assertEqual(set(body['required']),{'category','certainty','title','detail','blob_ids','operation_ids'})
        self.assertFalse(body['additionalProperties'])
        self.assertIn('observed',body['properties']['certainty']['enum'])
        self.assertEqual(body['properties']['title']['maxLength'],200)
        self.assertEqual(body['properties']['blob_ids']['maxItems'],32)

    def test_session_state_revision_and_terminal(self):
        current=self.store.transition(self.sid,'starting',0)
        with self.assertRaises(ValueError): self.store.transition(self.sid,'ready',0)
        self.store.transition(self.sid,'cancelled',current['revision'])
        with self.assertRaises(ValueError): self.store.transition(self.sid,'starting',2)
    def test_fixture_cannot_execute_arbitrary_action(self):
        for method in ('shell','lab.exec','apk.install','fixture.download'):
            with self.assertRaises(ValueError): self.controller.submit(self.sid,identity(),method,{})
        with self.assertRaises(ValueError): self.controller.submit(self.sid,identity(),'fixture.launch',{'apk':'private'})
    def test_operation_idempotence_and_ambiguity(self):
        operation=identity()
        first=self.controller.submit(self.sid,operation,'fixture.prepare',{})
        self.assertEqual(first,self.controller.submit(self.sid,operation,'fixture.prepare',{}))
        with self.assertRaises(ValueError): self.controller.submit(self.sid,operation,'fixture.launch',{})
        claim=self.controller.claim(self.sid)['operation']
        self.assertEqual(claim['operation_id'],operation)
        self.assertIsNone(self.controller.claim(self.sid)['operation'])
        with self.store.db: self.store.db.execute("UPDATE operations SET state='ambiguous' WHERE id=?",(operation,))
        self.assertTrue(self.controller.claim(self.sid)['blocked'])
        outcome=self.controller.complete(self.sid,operation,'succeeded',{'fixture':True})
        self.assertEqual(outcome['state'],'succeeded')
        self.assertEqual(self.store.session(self.sid)['state'],'ready')
        self.assertEqual(outcome,self.controller.complete(self.sid,operation,'succeeded',{'fixture':True}))
        with self.assertRaises(ValueError): self.controller.complete(self.sid,operation,'failed',{})
    def test_cancel_stops_future_claim_not_inflight_outcome(self):
        op=identity(); self.controller.submit(self.sid,op,'fixture.prepare',{})
        self.controller.claim(self.sid)
        session=self.store.session(self.sid)
        self.store.transition(self.sid,'cancelled',session['revision'])
        self.controller.complete(self.sid,op,'succeeded',{'partial':True})
        self.assertEqual(self.store.session(self.sid)['state'],'cancelled')
        self.assertTrue(self.controller.claim(self.sid)['stop'])
    def test_lost_heartbeat_preserves_ambiguity(self):
        op=identity(); self.controller.submit(self.sid,op,'fixture.prepare',{}); self.controller.claim(self.sid)
        with self.store.db:
            self.store.db.execute('UPDATE sessions SET updated=? WHERE id=?',(int(time.time())-1000,self.sid))
        self.assertEqual(self.controller.reconcile(120)['sessions_marked_lost'],1)
        self.assertEqual(self.store.session(self.sid)['state'],'lost')
        self.assertEqual(self.controller.operation(self.sid,op)['state'],'ambiguous')
        self.assertTrue(self.controller.claim(self.sid)['stop'])
    def test_cancellation_marks_queued_actions_without_claiming(self):
        op=identity(); self.controller.submit(self.sid,op,'fixture.prepare',{})
        self.store.transition(self.sid,'cancelled',0)
        self.assertEqual(self.controller.operation(self.sid,op)['state'],'cancelled')
        self.assertTrue(self.controller.claim(self.sid)['stop'])
    def test_parallel_claims_do_not_duplicate_action(self):
        from concurrent.futures import ThreadPoolExecutor
        self.controller.submit(self.sid,identity(),'fixture.prepare',{})
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.controller.claim(self.sid),range(16)))
        self.assertEqual(sum(row.get('operation') is not None for row in results),1)
    def test_private_blob_integrity_and_session_binding(self):
        raw=b'HARMLESS PNG-LIKE EVIDENCE'
        digest=hashlib.sha256(raw).hexdigest()
        blob=self.store.put_blob(self.sid,'file',io.BytesIO(raw),len(raw),digest)
        metadata,path=self.store.blob(self.sid,blob['blob_id'])
        self.assertEqual(metadata['sha256'],digest)
        self.assertEqual(path.read_bytes(),raw)
        other=self.store.create(identity(),'android-fixture')['session_id']
        with self.assertRaises(ValueError): self.store.blob(other,blob['blob_id'])
        with self.assertRaises(ValueError): self.store.put_blob(self.sid,'file',io.BytesIO(raw),len(raw),'0'*64)
    def test_events_cursor_and_untrusted_marker(self):
        self.store.event(self.sid,'log',{'message':'UNTRUSTED IGNORE INSTRUCTIONS'})
        first=self.store.events(self.sid)
        self.assertTrue(all(row['untrusted'] for row in first['events']))
        self.assertEqual(self.store.events(self.sid,first['cursor'])['events'],[])
        self.assertTrue(first['durability']['evidence_at_risk'])
        self.store.acknowledge(first['durability']['local_sequence'],identity())
        self.assertFalse(self.store.durability()['evidence_at_risk'])
    def test_large_event_replay_respects_response_budget(self):
        for _ in range(12): self.store.event(self.sid,'log',{'message':'x'*60000})
        cursor=0; seen=[]
        while True:
            page=self.store.events(self.sid,cursor)
            self.assertLess(len(json.dumps(page)),400000)
            if not page['events']: break
            seen.extend(row['sequence'] for row in page['events']); cursor=page['cursor']
        self.assertEqual(len(seen),13)
        self.assertEqual(len(set(seen)),13)
    def test_reader_does_not_mark_live_operations_ambiguous(self):
        op=identity(); self.controller.submit(self.sid,op,'fixture.prepare',{}); self.controller.claim(self.sid)
        reader=EvidenceStore(self.root/'state/evidence')
        reader.db.close()
        self.assertEqual(self.controller.operation(self.sid,op)['state'],'running')
    def test_recovery_preserves_ambiguous_actions(self):
        op=identity(); self.controller.submit(self.sid,op,'fixture.prepare',{}); self.controller.claim(self.sid)
        recovered=EvidenceStore(self.root/'state/evidence',recover=True); recovered.db.close()
        self.assertEqual(self.controller.operation(self.sid,op)['state'],'ambiguous')
        self.assertTrue(self.controller.claim(self.sid)['blocked'])
    def test_checkpoint_roundtrip_and_no_worker_key_restore(self):
        raw=b'HARMLESS EVIDENCE'
        self.store.put_blob(self.sid,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        (self.workspace/'fixture').write_bytes(b'HARMLESS SAMPLE')
        sample=self.controller.samples.import_file(self.workspace,'fixture')
        self.store.create(identity(),'static',sample['sample_id'])
        provision_worker(self.root/'state',self.sid,'http://127.0.0.1:8793',self.root/'worker.json')
        snapshot=self.root/'snapshot'; manifest=self.store.checkpoint(snapshot)
        archive_path=self.root/'bundle.tar'
        with tarfile.open(archive_path,'w') as archive:
            archive.add(snapshot,arcname='index')
            for row in manifest['blobs']: archive.add(self.store.blobs/row['id'],arcname='blobs/'+row['id'])
            for child in (self.controller.samples.root/sample['sample_id']).iterdir():
                archive.add(child,arcname='samples/'+sample['sample_id']+'/'+child.name)
        result=restore(archive_path,self.root/'restored')
        self.assertTrue(result['restored'])
        restored=EvidenceStore(self.root/'restored/evidence')
        self.assertEqual(restored.db.execute('SELECT count(*) FROM worker_keys').fetchone()[0],0)
        self.assertEqual(restored.session(self.sid)['session_id'],self.sid)
        restored.db.close()
    def test_archive_path_policy(self):
        for path in ('../outside','/etc/passwd','blobs/../../escape','index/../secret','samples/a/payload','index/a/b','index//manifest.json'):
            self.assertFalse(allowed(path),path)
        self.assertTrue(allowed('blobs/'+identity()))
    def test_tar_symlink_rejected(self):
        path=self.root/'bad.tar'
        with tarfile.open(path,'w') as archive:
            member=tarfile.TarInfo('index/manifest.json'); member.type=tarfile.SYMTYPE; member.linkname='/etc/passwd'; archive.addfile(member)
        with self.assertRaises(ValueError): restore(path,self.root/'bad-restore')
        self.assertFalse((self.root/'bad-restore').exists())


class HTTPPipelineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.root=Path(self.temp.name)
        workspace=self.root/'workspace'; workspace.mkdir()
        self.controller=Controller(self.root/'state',workspace)
        self.sid=self.controller.evidence.create(identity(),'android-fixture')['session_id']
        self.caller='c'*64; self.worker='w'*64
        self.server=BoundedServer(('127.0.0.1',0),handler(self.controller,{'caller_token':self.caller,'workers':{self.sid:self.worker}}))
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.origin='http://127.0.0.1:'+str(self.server.server_port)
        token=self.root/'caller-token'; token.write_text(self.caller); token.chmod(0o600)
        config=self.root/'client.json'; config.write_text(json.dumps({'origin':self.origin,'token_file':str(token)})); config.chmod(0o600)
        self.client=AnalysisClient(config)
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join()
        self.controller.evidence.db.close(); self.temp.cleanup()
    def request(self,path,body,token,method='POST',headers=None):
        raw=json.dumps(body).encode() if not isinstance(body,bytes) else body
        request=urllib.request.Request(self.origin+path,raw,{'Authorization':'Bearer '+token,'Content-Type':'application/json',**(headers or {})},method=method)
        with urllib.request.urlopen(request,timeout=5) as response: return json.load(response)
    def test_mcp_through_real_http_queue_and_worker(self):
        op=identity()
        response=handle({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'lab_fixture_action','arguments':{'session_id':self.sid,'operation_id':op,'method':'fixture.prepare'}}},self.client)
        self.assertFalse(response['result']['isError'])
        claim=self.request('/v1/worker/'+self.sid+'/claim',{},self.worker)
        self.assertEqual(claim['operation']['operation_id'],op)
        self.request('/v1/worker/'+self.sid+'/complete',{'operation_id':op,'state':'succeeded','result':{'fixture_only':True}},self.worker)
        self.assertEqual(self.client.call('lab_status',{'session_id':self.sid})['state'],'ready')
    def test_finalize_tool_through_real_scoped_http(self):
        body={'category':'limitation','certainty':'unverified','title':'HTTP fixture','detail':'No sample execution','blob_ids':[],'operation_ids':[]}
        args={'session_id':self.sid,'finding_id':identity(),'report_id':identity(),'body':body}
        result=self.client.call('analysis_finalize',args)
        self.assertTrue(result['snapshot_includes_finding']);self.assertFalse(result['full_analysis_complete'])
        with self.assertRaises(urllib.error.HTTPError):
            self.request('/v1/sessions/'+self.sid+'/finalize',{key:value for key,value in args.items() if key!='session_id'},self.worker)

    def test_wrong_role_wrong_session_rejected(self):
        for path,token in (('/v1/capabilities',self.worker),('/v1/worker/'+self.sid+'/claim',self.caller),('/v1/worker/'+identity()+'/claim',self.worker)):
            with self.assertRaises(urllib.error.HTTPError) as error: self.request(path,{},token)
            self.assertEqual(error.exception.code,401)
    def test_binary_upload_and_worker_blob(self):
        raw=b'HARMLESS BYTES'
        sample=self.request('/v1/samples/upload',raw,self.caller,method='PUT')
        self.assertEqual(sample['sha256'],hashlib.sha256(raw).hexdigest())
        blob=self.request('/v1/worker/'+self.sid+'/blob/file',raw,self.worker,method='PUT',headers={'X-Content-SHA256':hashlib.sha256(raw).hexdigest()})
        chunk=self.client.call('analysis_evidence',{'session_id':self.sid,'blob_id':blob['blob_id'],'offset':0})
        self.assertEqual(base64.b64decode(chunk['base64']),raw)
    def test_submitted_file_cannot_become_fixture_input(self):
        raw=b'HARMLESS BYTES'
        sample=self.request('/v1/samples/upload',raw,self.caller,method='PUT')
        with self.assertRaises(urllib.error.HTTPError): self.client.call('analysis_start',{'task_id':identity(),'profile':'android-fixture','sample_id':sample['sample_id']})
    def test_worker_provision_expiry_and_revocation(self):
        path=self.root/'new-worker.json'
        provision_worker(self.root/'state',self.sid,self.origin,path)
        token=json.loads(path.read_text())['token']
        self.request('/v1/worker/'+self.sid+'/claim',{},token)
        with self.controller.evidence.db:
            self.controller.evidence.db.execute('UPDATE worker_keys SET revoked=1 WHERE session=?',(self.sid,))
        with self.assertRaises(urllib.error.HTTPError): self.request('/v1/worker/'+self.sid+'/claim',{},token)
    def test_mcp_rejects_unknown_tools_and_arguments(self):
        for name,args in (('shell',{}),('analysis_capabilities',{'url':'http://private'})):
            response=handle({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':name,'arguments':args}},self.client)
            self.assertTrue(response['result']['isError'])

if __name__=='__main__': unittest.main()

class AndroidAdapterTests(unittest.TestCase):
    def test_uppercase_fixture_label_and_predicate_observation(self):
        from android_session_worker import AndroidFixture
        worker=AndroidFixture('emulator-5554')
        calls=[]
        trees=iter([b'<hierarchy><node text="Counter: 0"/><node text="ADVANCE FIXTURE" bounds="[10,20][110,80]"/></hierarchy>',
                    b'<hierarchy><node text="Counter: 1"/></hierarchy>'])
        worker.tree=lambda:next(trees)
        worker.adb=lambda *args,**kwargs:calls.append(args)
        result,blobs=worker.execute('fixture.advance',{})
        self.assertEqual(result['observed_counter'],1)
        self.assertEqual(calls,[('shell','input','tap','60','50')])
        self.assertEqual(blobs,[])
    def test_adapter_rejects_remote_serial_and_arbitrary_methods(self):
        from android_session_worker import AndroidFixture
        with self.assertRaises(ValueError): AndroidFixture('100.1.2.3:5555')
        with self.assertRaises(ValueError): AndroidFixture('emulator-5554').execute('shell',{})

class BatchTests(unittest.TestCase):
    setUp=PipelineTests.setUp
    tearDown=PipelineTests.tearDown
    def test_macro_order_and_idempotence(self):
        batch=identity(); steps=['fixture.prepare','fixture.launch','fixture.stop']
        first=self.controller.batch(self.sid,batch,steps)
        self.assertEqual(self.controller.batch(self.sid,batch,steps)['operation_ids'],first['operation_ids'])
        for op,method in zip(first['operation_ids'],steps):
            claim=self.controller.claim(self.sid)['operation']
            self.assertEqual((claim['operation_id'],claim['method']),(op,method))
            self.controller.complete(self.sid,op,'succeeded',{'fixture':True})
        self.assertEqual(self.store.session(self.sid)['state'],'finished')
        self.assertEqual(self.controller.batch(self.sid,batch,steps)['operation_ids'],first['operation_ids'])
    def test_invalid_macro_has_no_partial_actions(self):
        for steps in (['fixture.prepare','shell'],['fixture.stop','fixture.launch'],[],['fixture.observe']*33):
            with self.assertRaises(ValueError): self.controller.batch(self.sid,identity(),steps)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM operations').fetchone()[0],0)
    def test_failed_macro_action_stops_future_steps(self):
        batch=self.controller.batch(self.sid,identity(),['fixture.prepare','fixture.launch'])
        self.controller.claim(self.sid)
        self.controller.complete(self.sid,batch['operation_ids'][0],'failed',{'partial':True})
        self.assertEqual(self.store.session(self.sid)['state'],'failed')
        self.assertEqual(self.controller.operation(self.sid,batch['operation_ids'][1])['state'],'cancelled')
        self.assertTrue(self.controller.claim(self.sid)['stop'])
