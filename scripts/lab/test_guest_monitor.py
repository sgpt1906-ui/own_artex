import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from guest_monitor import GuestMonitor

class GuestMonitorTests(unittest.TestCase):
    def test_private_status_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); endpoint=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            endpoint.bind(str(root/'qmp.sock')); endpoint.listen(1)
            errors=[]
            def server():
                try:
                    with endpoint.accept()[0] as conn,conn.makefile('rwb',buffering=0) as stream:
                        stream.write(b'{"QMP":{"version":{}}}\r\n')
                        for method in ('qmp_capabilities','query-status'):
                            value=json.loads(stream.readline()); self.assertEqual(value['execute'],method)
                            result={} if method=='qmp_capabilities' else {'running':True,'status':'running'}
                            stream.write(json.dumps({'return':result,'id':value['id']}).encode()+b'\n')
                except Exception as exc: errors.append(exc)
                finally: endpoint.close()
            worker=threading.Thread(target=server); worker.start()
            try: self.assertEqual(GuestMonitor(root).status(),{'running':True,'status':'running'})
            finally: worker.join(timeout=5)
            self.assertFalse(worker.is_alive()); self.assertEqual(errors,[])
    def test_public_directory_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory,0o755)
            with self.assertRaises(ValueError): GuestMonitor(directory)
    def test_arbitrary_monitor_command_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError): GuestMonitor(directory).command('human-monitor-command',{'command-line':'info registers'})
    def test_symlink_monitor_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory); (root/'qmp.sock').symlink_to('/tmp/nonexistent')
            with self.assertRaises(ValueError): GuestMonitor(root).status()
