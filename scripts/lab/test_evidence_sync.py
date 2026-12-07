import threading
import tempfile
from pathlib import Path
from unittest.mock import patch
from evidence_store import EvidenceStore
import uuid
import unittest
from evidence_sync import synchronize,publish_changed

class EvidenceSyncTests(unittest.TestCase):
    def test_graceful_stop_flushes_final_checkpoint(self):
        stop=threading.Event(); calls=[]
        def publish(*args): calls.append(args); return {'sequence':len(calls)}
        def wait(_): stop.set(); return True
        result=synchronize('state','remote','recipient',stop,publisher=publish,wait=wait)
        self.assertEqual(len(calls),2)
        self.assertTrue(result['final_checkpoint'])
        self.assertEqual(result['last']['sequence'],2)
    def test_failure_does_not_invent_remote_commit(self):
        stop=threading.Event()
        def publish(*args): raise ValueError('fixed fixture failure')
        def wait(_): stop.set(); return True
        result=synchronize('state','remote','recipient',stop,publisher=publish,wait=wait)
        self.assertFalse(result['final_checkpoint'])
        self.assertEqual(result['committed'],0)
        self.assertIsNone(result['last'])
    def test_invalid_cadence_rejected(self):
        with self.assertRaises(ValueError): synchronize('state','remote','recipient',threading.Event(),interval=0)

if __name__=='__main__': unittest.main()

class UnchangedCheckpointTests(unittest.TestCase):
    def test_no_repeated_idle_full_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            store=EvidenceStore(Path(directory)/'evidence')
            bundle=str(uuid.uuid4());store.acknowledge(0,bundle);store.db.close()
            with patch('evidence_sync.publish') as upload:
                result=publish_changed(directory,'remote:fixture','recipient')
                self.assertTrue(result['unchanged']);self.assertEqual(result['bundle_id'],bundle)
                upload.assert_not_called()
    def test_first_empty_checkpoint_is_not_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch('evidence_sync.publish',return_value={'sequence':0}) as upload:
                self.assertEqual(publish_changed(directory,'remote:fixture','recipient'),{'sequence':0})
                upload.assert_called_once()

    def test_quarantined_sample_prevents_idle_skip(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); store=EvidenceStore(root/'evidence')
            store.acknowledge(0,str(uuid.uuid4()));store.db.close()
            (root/'samples'/'fixture').mkdir(parents=True)
            with patch('evidence_sync.publish',return_value={'sequence':0}) as upload:
                publish_changed(root,'remote:fixture','recipient');upload.assert_called_once()
