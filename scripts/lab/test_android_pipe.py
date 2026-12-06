"""Real pipe transport checks; no emulator, APK or guest process started."""
import os
import threading
from types import SimpleNamespace
import unittest

from android_isolated_client import IsolatedAndroid

class AndroidPipe(unittest.TestCase):
    def setUp(self):
        reader,writer=os.pipe();self.reader=reader;self.writer=os.fdopen(writer,'wb',buffering=0)
        os.set_blocking(writer,False)
        self.client=object.__new__(IsolatedAndroid);self.client.process=SimpleNamespace(stdin=self.writer)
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
    def test_closed_pipe_is_not_success(self):
        os.close(self.reader);self.reader=None
        with self.assertRaises(BrokenPipeError):self.client._write(b'fixture',timeout=.1)

if __name__=='__main__':unittest.main()
