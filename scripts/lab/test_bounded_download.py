"""Exercise bounded persistence streaming with a real inert child process."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from evidence_catalog import bounded_download

class BoundedDownload(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        executable=self.root/'rclone'
        executable.write_text('''#!/usr/bin/python3
import os,sys,time
mode=sys.argv[2]
if mode=='pause':time.sleep(60)
if mode=='error':raise SystemExit(2)
if mode=='over':os.write(1,b'x'*100000)
else:os.write(1,b'fixture')
''');executable.chmod(0o700)
        self.environment=patch.dict(os.environ,{'PATH':str(self.root)+':'+os.environ.get('PATH','')});self.environment.start()
        self.destination=self.root/'download'
    def tearDown(self):self.environment.stop();self.temp.cleanup()
    def test_stream_exact_budget(self):
        bounded_download('exact',self.destination,7)
        self.assertEqual(self.destination.read_bytes(),b'fixture');self.assertEqual(self.destination.stat().st_mode&0o777,0o600)
    def test_over_budget_and_failure_leave_no_partial(self):
        for mode in ('over','error'):
            with self.subTest(mode=mode),self.assertRaises(ValueError):bounded_download(mode,self.destination,8)
            self.assertFalse(self.destination.exists())
    def test_timeout_kills_child_and_removes_partial(self):
        with self.assertRaises(ValueError):bounded_download('pause',self.destination,8,timeout=.1)
        self.assertFalse(self.destination.exists())
    def test_existing_file_never_clobbered(self):
        self.destination.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):bounded_download('exact',self.destination,8)
        self.assertEqual(self.destination.read_bytes(),b'keep')
    def test_symlink_never_followed_or_deleted(self):
        other=self.root/'other';other.write_bytes(b'keep');self.destination.symlink_to(other)
        with self.assertRaises(FileExistsError):bounded_download('exact',self.destination,8)
        self.assertTrue(self.destination.is_symlink());self.assertEqual(other.read_bytes(),b'keep')
    def test_capacity_is_positive_bounded_integer(self):
        for capacity in (0,-1,True,2**40,'8'):
            with self.subTest(capacity=capacity),self.assertRaises(ValueError):bounded_download('exact',self.destination,capacity)
        self.assertFalse(self.destination.exists())

if __name__=='__main__':unittest.main()
