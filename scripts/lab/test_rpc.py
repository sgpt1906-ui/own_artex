import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.error
import uuid

sys.path.insert(0, str(Path(__file__).parent))
from broker import Rejected
from rpc import Engine, MAX_TRANSFER, MAX_SPOOL
from worker import handler
from transport import BoundedServer

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.sid = str(uuid.uuid4())
        self.engine = Engine(self.temp.name, self.sid)
    def tearDown(self):
        self.engine.db.close()
        self.temp.cleanup()
    def request(self, method, params=None, **kwargs):
        return {'version':1, 'session_id':self.sid, 'operation_id':str(uuid.uuid4()),
                'timestamp':int(time.time()), 'method':method, 'params':params or {}, **kwargs}
    def call(self, method, params=None):
        return self.engine.handle(self.request(method, params))['result']
    def begin(self, data, digest=None):
        return self.call('transfer.begin', {'length':len(data), 'sha256':digest or hashlib.sha256(data).hexdigest()})['upload_id']
    def test_capabilities_no_execution(self):
        value = self.call('capabilities')
        self.assertTrue(value['fixture_only'])
        self.assertFalse(value['sample_execution'])
    def test_batch_and_idempotency(self):
        request = self.request('fixture.batch', {'steps':[{'action':'advance','value':1},{'action':'assert','value':1}]})
        one = self.engine.handle(request)
        self.assertEqual(self.engine.handle(request), one)
        self.assertEqual(self.call('fixture.observe')['sequence'], 1)
    def test_batch_rollback_on_failed_assertion(self):
        with self.assertRaises(Rejected):
            self.call('fixture.batch', {'steps':[{'action':'advance','value':5},{'action':'assert','value':9}]})
        self.assertEqual(self.call('fixture.observe')['sequence'], 0)
    def test_event_cursor(self):
        self.call('fixture.batch', {'steps':[{'action':'advance','value':2},{'action':'advance','value':3}]})
        self.assertEqual(self.call('events.read', {'after':1})['events'], [{'sequence':2,'value':3}])
    def test_session_and_expiry(self):
        for changes in ({'session_id':str(uuid.uuid4())}, {'timestamp':0}, {'timestamp':int(time.time())+1000}, {'version':2}, {'version':True}):
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                self.engine.handle(self.request('fixture.observe', **changes))
    def test_operation_conflict(self):
        request = self.request('fixture.observe')
        self.engine.handle(request)
        request['method'] = 'capabilities'
        with self.assertRaises(Rejected): self.engine.handle(request)
    def test_forbidden_ops(self):
        for method in ('exec','shell','lab_exec','debug','http_proxy','read_secret','../broker'):
            with self.subTest(method=method), self.assertRaises(Rejected): self.call(method)
    def test_restart_replays_result(self):
        request = self.request('fixture.batch', {'steps':[{'action':'advance','value':2}]})
        result = self.engine.handle(request)
        self.engine.db.close()
        self.engine = Engine(self.temp.name, self.sid)
        self.assertEqual(self.engine.handle(request), result)
        self.assertEqual(self.call('fixture.observe')['sequence'], 1)
    def test_file_roundtrip(self):
        data = b'harmless-test-evidence\x00'*20000
        upload = self.begin(data)
        for offset in range(0,len(data),128*1024):
            chunk = data[offset:offset+128*1024]
            request = self.request('transfer.chunk', {'upload_id':upload,'offset':offset,'data':base64.b64encode(chunk).decode()})
            self.assertEqual(self.engine.handle(request), self.engine.handle(request))
        self.assertTrue(self.call('transfer.finish', {'upload_id':upload})['verified'])
        received = b''
        while len(received) < len(data):
            value = self.call('transfer.read', {'upload_id':upload,'offset':len(received),'length':100000})
            received += base64.b64decode(value['data'])
        self.assertEqual(received,data)
    def test_partial_and_hash_failure(self):
        upload = self.begin(b'hello', '0'*64)
        with self.assertRaises(Rejected): self.call('transfer.finish', {'upload_id':upload})
        with self.assertRaises(Rejected): self.call('transfer.read', {'upload_id':upload,'offset':0,'length':4})
        self.call('transfer.chunk', {'upload_id':upload,'offset':0,'data':base64.b64encode(b'hello').decode()})
        with self.assertRaises(Rejected): self.call('transfer.finish', {'upload_id':upload})
    def test_traversal_and_bad_chunk(self):
        with self.assertRaises(Rejected): self.call('transfer.finish', {'upload_id':'../../secret'})
        upload = self.begin(b'hello')
        for changes in ({'offset':1}, {'data':'!bad!'}, {'data':base64.b64encode(b'too many bytes').decode()}):
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                self.call('transfer.chunk', {'upload_id':upload,'offset':0,'data':base64.b64encode(b'hello').decode(),**changes})
    def test_spool_bound_to_session(self):
        with self.assertRaises(Rejected):
            Engine(self.temp.name, str(uuid.uuid4()))
    def test_operation_reconciliation(self):
        request = self.request('fixture.batch', {'steps':[{'action':'advance','value':7}]})
        original = self.engine.handle(request)
        result = self.call('operations.get', {'operation_id':request['operation_id']})
        self.assertTrue(result['found'])
        self.assertEqual(result['operation'], original)
    def test_response_budget_fails_closed(self):
        import rpc
        from unittest.mock import patch
        with patch.object(rpc, 'MAX_LEDGER', 1), self.assertRaises(Rejected):
            self.call('fixture.batch', {'steps':[{'action':'advance','value':5}]})
        self.assertEqual(self.call('fixture.observe')['sequence'], 0)
    def test_size_bound(self):
        with self.assertRaises(Rejected): self.call('transfer.begin', {'length':MAX_TRANSFER+1,'sha256':'0'*64})
    def test_upload_symlink_rejected(self):
        upload = self.begin(b'hello')
        path = Path(self.temp.name)/(upload+'.blob')
        path.unlink()
        outside = Path(self.temp.name)/'outside'
        outside.write_bytes(b'PRIVATE')
        path.symlink_to(outside)
        with self.assertRaises(OSError): self.call('transfer.chunk', {'upload_id':upload,'offset':0,'data':'aGVsbG8='})
        self.assertEqual(outside.read_bytes(), b'PRIVATE')

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.sid = str(uuid.uuid4())
        self.engine = Engine(self.temp.name, self.sid)
        self.server = BoundedServer(('127.0.0.1',0), handler(self.engine,'x'*48))
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
    def tearDown(self):
        self.server.shutdown();self.thread.join();self.server.server_close()
        self.engine.db.close();self.temp.cleanup()
    def request(self, raw, token='x'*48):
        request = urllib.request.Request('http://127.0.0.1:'+str(self.server.server_port)+'/v1/rpc',raw,
                                         {'Content-Type':'application/json','Authorization':'Bearer '+token})
        try:
            with urllib.request.urlopen(request) as response: return response.status,json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code,json.load(exc)
    def test_unauthenticated(self):
        self.assertEqual(self.request(b'{}','bad')[0],401)
    def test_duplicate_json_and_nonfinite_rejected(self):
        for raw in (b'{"version":1,"version":2}', b'{"timestamp":NaN}'):
            self.assertEqual(self.request(raw)[0],400)
    def test_live_exchange(self):
        request={'version':1,'session_id':self.sid,'operation_id':str(uuid.uuid4()),'timestamp':int(time.time()),
                 'method':'fixture.observe','params':{}}
        status,result = self.request(json.dumps(request).encode())
        self.assertEqual(status,200)
        self.assertTrue(result['result']['fixture'])
        self.assertEqual(result['session_id'],self.sid)

if __name__ == '__main__': unittest.main()
