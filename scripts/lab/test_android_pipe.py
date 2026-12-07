"""Real pipe transport checks; no emulator, APK or guest process started."""
import os
import json
import uuid
import threading
from types import SimpleNamespace
import unittest

from android_isolated_client import IsolatedAndroid,AndroidObservationUnavailable,AndroidOutcomeAmbiguous

class AndroidPipe(unittest.TestCase):
    def setUp(self):
        reader,writer=os.pipe();self.reader=reader;self.writer=os.fdopen(writer,'wb',buffering=0)
        os.set_blocking(writer,False)
        self.client=object.__new__(IsolatedAndroid);self.client.stop_event=None;self.client.process=SimpleNamespace(stdin=self.writer)
    def tearDown(self):
        self.writer.close()
        if self.reader is not None:os.close(self.reader)
    def test_large_frame_is_fully_written_across_partial_pipe_writes(self):
        frame=b'fixture-only-'*30000;observed=bytearray()
        def read():
            while len(observed)<len(frame):
                value=os.read(self.reader,5000)
                if not value:return
                observed.extend(value)
        worker=threading.Thread(target=read,daemon=True);worker.start()
        try:self.client._write(frame,timeout=3)
        finally:worker.join(timeout=4)
        self.assertFalse(worker.is_alive());self.assertEqual(bytes(observed),frame)
    def test_stalled_consumer_has_a_bounded_deadline(self):
        with self.assertRaises(ValueError):self.client._write(b'x'*1024**2,timeout=.05)
    def test_cancelled_supervisor_does_not_write_another_frame(self):
        self.client.stop_event=threading.Event();self.client.stop_event.set()
        with self.assertRaises(ValueError):self.client._write(b'fixture',timeout=.1)
    def test_closed_pipe_is_not_success(self):
        os.close(self.reader);self.reader=None
        with self.assertRaises(BrokenPipeError):self.client._write(b'fixture',timeout=.1)

class AndroidReadRejection(unittest.TestCase):
    def client(self,wrong_identity=False):
        client=object.__new__(IsolatedAndroid);client.ready=True;client.lock=threading.Lock();client.closed=False
        def write(frame):client.request=json.loads(frame)
        def read(timeout):return json.dumps({'id':str(uuid.uuid4()) if wrong_identity else client.request['id'],'ok':False,'error':'fixed observation unavailable'}).encode()
        def close():client.closed=True
        client._write=write;client._read=read;client.close=close
        return client
    def test_correlated_read_rejection_keeps_pipe_available(self):
        client=self.client()
        for _ in range(2):
            with self.assertRaises(AndroidObservationUnavailable):client.call('android.observe',{})
        self.assertTrue(client.ready);self.assertFalse(client.closed)
    def test_correlated_side_effect_error_remains_ambiguous_and_closes(self):
        client=self.client()
        with self.assertRaises(AndroidOutcomeAmbiguous):client.call('android.launch',{})
        self.assertFalse(client.ready);self.assertTrue(client.closed)
    def test_wrong_read_identity_still_closes_pipe(self):
        client=self.client(wrong_identity=True)
        with self.assertRaises(ValueError):client.call('android.observe',{})
        self.assertFalse(client.ready);self.assertTrue(client.closed)

if __name__=='__main__':unittest.main()
