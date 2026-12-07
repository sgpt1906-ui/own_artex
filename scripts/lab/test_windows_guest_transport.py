"""Offline guest-protocol fixture, not Windows execution or containment proof."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
import uuid

from windows_guest_transport import WindowsGuest,GuestOutcomeAmbiguous

class WindowsTransport(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        key=self.root/'guest-token';key.write_text('guest-fixture-only-'+'f'*64);key.chmod(0o600)
        (self.root/'manifest.json').write_text(json.dumps({'agent_sha256':'a'*64}))
        self.guest=WindowsGuest(self.root,key)
    def tearDown(self):self.temp.cleanup()
    def exchange(self,method,reply):
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);server.bind(str(self.root/'guest-agent.sock'));server.listen(1)
        requests=[]
        def serve():
            try:
                connection,_=server.accept()
                with connection,connection.makefile('rb') as reader:
                    request=json.loads(reader.readline());requests.append(request)
                    value=reply(request)
                    connection.sendall(value if isinstance(value,bytes) else json.dumps(value).encode()+b'\n')
            finally:server.close()
        worker=threading.Thread(target=serve,daemon=True);worker.start()
        try:return self.guest.call(method,{},timeout=2),requests
        finally:worker.join(timeout=4)
    def test_hello_negotiates_exact_identity_without_attestation_claim(self):
        result,_=self.exchange('guest.hello',lambda request:{'version':1,'id':request['id'],'ok':True,'result':{'agent_sha256':'a'*64,'ordinary_user':True,'network_listener':False}})
        self.assertTrue(result['ordinary_user']);self.assertFalse(self.guest.protocol_matched)
    def test_read_response_identity_conflict_is_rejected(self):
        with self.assertRaises(ValueError):self.exchange('guest.status',lambda request:{'version':1,'id':str(uuid.uuid4()),'ok':True,'result':{}})
    def test_duplicate_json_is_not_an_acknowledgement(self):
        with self.assertRaises(ValueError):self.exchange('guest.status',lambda request:('{"version":1,"id":"'+request['id']+'","ok":false,"ok":true,"result":{}}\n').encode())
    def test_unacknowledged_side_effect_is_ambiguous_not_retried(self):
        self.guest.protocol_matched=True
        with self.assertRaises(GuestOutcomeAmbiguous):self.exchange('guest.input.click',lambda request:b'{broken}\n')
    def test_staging_hash_and_distinct_operation_ids(self):
        payload=self.root/'payload';raw=b'HARMLESS TRANSFER FIXTURE'*6000;payload.write_bytes(raw)
        digest=hashlib.sha256(raw).hexdigest();identity=str(uuid.uuid4());calls=[];observed=bytearray()
        def call(method,params,operation_id=None):
            calls.append((method,operation_id))
            if method=='guest.sample.begin':return {'transfer_id':identity}
            if method=='guest.sample.chunk':
                self.assertEqual(params['offset'],len(observed));observed.extend(base64.b64decode(params['base64'],validate=True));return {'offset':len(observed)}
            return {'sample_id':identity,'sha256':digest,'length':len(raw),'executed':False}
        identities=[str(uuid.uuid4()) for _ in range((len(raw)+65535)//65536+2)]
        with patch.object(self.guest,'call',side_effect=call):result=self.guest.stage_sample(payload,digest,identities)
        self.assertEqual(bytes(observed),raw);self.assertFalse(result['executed']);self.assertEqual([operation for _,operation in calls],identities)
    def test_staging_wrong_hash_has_no_guest_side_effect(self):
        payload=self.root/'payload';payload.write_bytes(b'HARMLESS FIXTURE')
        with patch.object(self.guest,'call') as call:
            with self.assertRaises(ValueError):self.guest.stage_sample(payload,'0'*64,[str(uuid.uuid4()) for _ in range(3)])
            call.assert_not_called()
    def test_staging_bad_cursor_never_commits(self):
        payload=self.root/'payload';payload.write_bytes(b'HARMLESS FIXTURE');calls=[]
        def call(method,params,operation_id=None):
            calls.append(method)
            return {'transfer_id':str(uuid.uuid4())} if method=='guest.sample.begin' else {'offset':0}
        with patch.object(self.guest,'call',side_effect=call):
            with self.assertRaises(GuestOutcomeAmbiguous):self.guest.stage_sample(payload,hashlib.sha256(payload.read_bytes()).hexdigest(),[str(uuid.uuid4()) for _ in range(3)])
        self.assertNotIn('guest.sample.commit',calls)

if __name__=='__main__':unittest.main()
