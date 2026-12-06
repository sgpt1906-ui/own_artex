import threading
import unittest
from evidence_sync import synchronize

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
