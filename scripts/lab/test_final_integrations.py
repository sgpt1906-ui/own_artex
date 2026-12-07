"""Generated fixture contracts for new recovery/delivery source; no execution."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import uuid

from analysis_export import export
from session_controller import Controller


def identity():return str(uuid.uuid4())

class FinalIntegration(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        workspace=self.root/'workspace';workspace.mkdir();(workspace/'fixture').write_bytes(b'OWNED INERT FIXTURE')
        self.controller=Controller(self.root/'state',workspace);self.store=self.controller.evidence
        self.sample=self.controller.samples.import_file(workspace,'fixture')['sample_id'];self.task=identity()
    def tearDown(self):self.store.db.close();self.temp.cleanup()
    def reserve(self,request=None):
        return self.controller.session_requests.reserve(request or identity(),self.task,'static',self.sample)
    def test_reservation_retry_has_one_session_and_event(self):
        request=identity();first=self.reserve(request);second=self.reserve(request)
        self.assertEqual(first['session_id'],second['session_id']);self.assertTrue(second['existing'])
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sessions').fetchone()[0],1)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM events').fetchone()[0],1)
    def test_reservation_is_serialized_across_independent_connections(self):
        from concurrent.futures import ThreadPoolExecutor
        from types import SimpleNamespace
        from threading import Barrier
        from evidence_store import EvidenceStore
        from session_requests import SessionRequests
        stores=[EvidenceStore(self.root/'state'/'evidence') for _ in range(8)]
        clients=[SessionRequests(SimpleNamespace(evidence=store,samples=self.controller.samples)) for store in stores]
        barrier=Barrier(len(clients));request=identity()
        def invoke(client):
            barrier.wait(timeout=10)
            return client.reserve(request,self.task,'static',self.sample)
        try:
            with ThreadPoolExecutor(max_workers=len(clients)) as executor:results=list(executor.map(invoke,clients))
            self.assertEqual(len({row['session_id'] for row in results}),1)
            self.assertEqual(sum(not row['existing'] for row in results),1)
            self.assertEqual(self.store.db.execute('SELECT count(*) FROM events').fetchone()[0],1)
        finally:
            for store in stores:store.db.close()
    def test_reservation_rolls_back_request_session_and_event_together(self):
        with patch.object(self.store,'_event',side_effect=ValueError('injected event failure')):
            with self.assertRaises(ValueError):self.reserve()
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sessions').fetchone()[0],0)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM session_requests').fetchone()[0],0)
    def test_request_conflict_is_not_a_second_session(self):
        request=identity();self.reserve(request)
        with self.assertRaises(ValueError):self.controller.session_requests.reserve(request,identity(),'static',self.sample)
        self.assertEqual(self.store.db.execute('SELECT count(*) FROM sessions').fetchone()[0],1)
    def test_fixture_cannot_receive_submitted_payload(self):
        with self.assertRaises(ValueError):self.controller.session_requests.reserve(identity(),self.task,'android-fixture',self.sample)
    def test_catalog_keyset_reaches_older_sessions_with_equal_timestamps(self):
        for _ in range(105):self.reserve()
        with self.store.db:self.store.db.execute('UPDATE sessions SET created=100')
        first=self.store.session_catalog();second=self.store.session_catalog(after=first['next_after'])
        values=[row['session_id'] for row in first['sessions']+second['sessions']]
        self.assertEqual(len(values),105);self.assertEqual(len(set(values)),105)
        self.assertTrue(first['has_more']);self.assertFalse(second['has_more'])
        self.assertEqual(self.store.session_catalog(task_id=identity())['sessions'],[])
    def test_catalog_rejects_invalid_cursor(self):
        for value in ({'created_at':True,'session_id':identity()},{'created_at':2**70,'session_id':identity()},{'bad':'shape'}):
            with self.subTest(value=value),self.assertRaises(ValueError):self.store.session_catalog(after=value)
    def test_restore_validates_reservation_body_before_install(self):
        from evidence_restore import validate_core
        self.reserve();validate_core(self.store.db,10000)
        with self.store.db:self.store.db.execute("UPDATE session_requests SET digest=?",('0'*64,))
        with self.assertRaises(ValueError):validate_core(self.store.db,10000)
    def test_artifacts_are_session_and_kind_scoped(self):
        sid=self.reserve()['session_id'];other=self.reserve()['session_id'];raw=b'PRIVATE FIXTURE'
        first=self.store.put_blob(sid,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        self.store.put_blob(other,'file',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        self.assertEqual([row['blob_id'] for row in self.store.artifact_catalog(sid)['artifacts']],[first['blob_id']])
        self.assertEqual(self.store.artifact_catalog(sid,kind='file')['artifacts'],[])
    def test_readiness_cannot_claim_complete_project(self):
        result=self.controller.capabilities()['readiness']
        self.assertFalse(result['full_project_ready']);self.assertFalse(result['submitted_file_execution_available'])
        self.assertTrue(all(item['state']=='disabled_unverified' for item in result['paths'] if item['id'] in ('android-submitted','windows-submitted')))
    def test_export_recipient_rejects_links_permissions_and_unbounded_input(self):
        from analysis_export import recipient
        target=self.root/'recipient';target.write_text('age1'+'a'*50);target.chmod(0o600)
        self.assertTrue(recipient(target).startswith('age1'))
        link=self.root/'recipient-link';link.symlink_to(target)
        with self.assertRaises(ValueError):recipient(link)
        target.chmod(0o644)
        with self.assertRaises(ValueError):recipient(target)
        target.chmod(0o600);target.write_text('age1'+'a'*300)
        with self.assertRaises(ValueError):recipient(target)
    def test_export_selection_atomicity_without_claiming_crypto_proof(self):
        sid=self.reserve()['session_id'];other=self.reserve()['session_id']
        for session,raw in ((sid,b'SELECTED PRIVATE FIXTURE'),(other,b'OTHER SESSION MUST NOT EXPORT')):
            self.store.put_blob(session,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        recipient=self.root/'recipient';recipient.write_text('age1'+'a'*50);recipient.chmod(0o600)
        destination=self.root/'delivery.age';observed=[]
        def fake_encrypt(args,timeout):
            # Only selection/archive/publication is exercised here. This fake
            # is not age encryption and is never used outside this test.
            observed.append(args[0]);Path(args[args.index('-o')+1]).write_bytes(b'FAKE-FIXTURE-ONLY'+Path(args[-1]).read_bytes())
        with patch('analysis_export.command',side_effect=fake_encrypt):result=export(self.root/'state',sid,recipient,destination)
        self.assertEqual(observed,['age']);self.assertFalse(result['submitted_payload_included'])
        data=destination.read_bytes()[len(b'FAKE-FIXTURE-ONLY'):]
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            self.assertFalse(any('sqlite' in name or 'token' in name or 'policy' in name or 'payload' in name for name in archive.getnames()))
            manifest=json.load(archive.extractfile('manifest.json'))
            self.assertEqual(manifest['session']['session_id'],sid)
            self.assertEqual(len(manifest['objects']),1)
        self.assertNotIn(b'OTHER SESSION MUST NOT EXPORT',data)
        with patch('analysis_export.command',side_effect=AssertionError('must not encrypt again')):
            with self.assertRaises(ValueError):export(self.root/'state',sid,recipient,destination)

if __name__=='__main__':unittest.main()
