"""Real loopback gateway requests; fake fixed upstream, no worker credentials."""
import http.client
import json
import threading
import unittest
from unittest.mock import patch
import uuid

from transport import BoundedServer
from worker_gateway import handler

Connection=http.client.HTTPConnection

class Reply:
    status=200
    def getheader(self,key):return {'Content-Length':'2'}.get(key)
    def read(self,_):return b'{}'

class Upstream:
    calls=[]
    def __init__(self,host,port,timeout):
        self.request={'host':host,'port':port,'headers':{},'body':b''};self.calls.append(self.request)
    def putrequest(self,method,path,**_):self.request.update(method=method,path=path)
    def putheader(self,key,value):self.request['headers'][key]=value
    def endheaders(self):pass
    def send(self,value):self.request['body']+=value
    def getresponse(self):return Reply()
    def close(self):pass

class GatewayHTTP(unittest.TestCase):
    def setUp(self):
        Upstream.calls=[];self.server=BoundedServer(('127.0.0.1',0),handler('static'))
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.mock=patch('worker_gateway.http.client.HTTPConnection',Upstream);self.mock.start()
        self.path='/v1/tool-worker/'+str(uuid.uuid4())+'/heartbeat'
    def tearDown(self):
        self.mock.stop();self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)
    def request(self,headers=None,path=None,body=b'{}'):
        connection=Connection('127.0.0.1',self.server.server_port,timeout=3)
        connection.putrequest('POST',path or self.path)
        entries=headers if headers is not None else [('Content-Length',str(len(body))),('Authorization','Bearer '+'f'*64),('Content-Type','application/json')]
        for key,value in entries:connection.putheader(key,value)
        connection.endheaders(body)
        try:
            response=connection.getresponse();raw=response.read()
            self.assertEqual(response.getheader('Cache-Control'),'no-store')
            return response.status,json.loads(raw)
        finally:connection.close()
    def test_only_scoped_headers_reach_fixed_internal_target(self):
        self.assertEqual(self.request(headers=[('Content-Length','2'),('Authorization','Bearer '+'f'*64),('Content-Type','application/json'),('Cookie','must-not-forward'),('X-Forwarded-Host','attacker.invalid')])[0],200)
        self.assertEqual(len(Upstream.calls),1);value=Upstream.calls[0]
        self.assertEqual((value['host'],value['port']),('lab-analysis',8793));self.assertEqual(value['body'],b'{}')
        self.assertEqual(set(value['headers']),{'Authorization','Content-Length','Content-Type'})
    def test_ambiguous_authority_and_framing_rejected_before_upstream(self):
        base=[('Content-Length','2'),('Authorization','Bearer '+'f'*64),('Content-Type','application/json')]
        variants=[base+[('Content-Length','2')],base+[('Authorization','Bearer '+'g'*64)],base+[('Transfer-Encoding','chunked')],
                  [('Content-Length','-1'),*base[1:]],[('Content-Length','65537'),*base[1:]],
                  [('Content-Length','2'),('Authorization','Bearer short'),base[-1]],
                  [base[0],base[1],('Content-Type','text/plain')]]
        for headers in variants:
            with self.subTest(headers=[key for key,_ in headers]):self.assertEqual(self.request(headers=headers)[0],400)
        self.assertEqual(Upstream.calls,[])
    def test_caller_routes_never_forwarded(self):
        for path in ['/v1/capabilities','/v1/samples/upload',self.path+'?query=escape',self.path.replace('/heartbeat','/read%2fextra')]:
            with self.subTest(path=path):self.assertEqual(self.request(path=path)[0],400)
        self.assertEqual(Upstream.calls,[])

if __name__=='__main__':unittest.main()
