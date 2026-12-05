import json
from pathlib import Path
import tempfile
import unittest
import uuid

from client import Client, ClientError, NoRedirect
from mcp_server import handle, TOOLS

class ClientTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.secret=Path(self.temp.name)/'caller'
        self.secret.write_text('DUMMY_CALLER_'+'x'*40)
        self.secret.chmod(0o600)
        self.config=Path(self.temp.name)/'config.json'
        self.write()
    def tearDown(self): self.temp.cleanup()
    def write(self, **values):
        self.config.write_text(json.dumps({'broker_url':'http://lab-broker:8791', 'caller_token_file':str(self.secret), **values}))
    def test_private_caller_token_not_pat(self):
        client=Client(self.config)
        self.assertFalse(hasattr(client,'_pat'))
        self.secret.chmod(0o644)
        with self.assertRaises(ClientError): Client(self.config)
    def test_fixed_origin(self):
        for url in ('file:///etc/passwd','http://user:password@host','https://host/path','https://host?query=x','https://host#x'):
            self.write(broker_url=url)
            with self.subTest(url=url), self.assertRaises(ClientError): Client(self.config)
    def test_narrow_client_routes(self):
        client=Client(self.config)
        calls=[]
        client._request=lambda *args: calls.append(args) or {}
        client.start('android-preflight')
        sid=str(uuid.uuid4())
        client.status(sid);client.cancel(sid)
        self.assertEqual(calls[0][1],'/v1/sessions')
        self.assertEqual(calls[1],('POST','/v1/sessions/'+sid+'/refresh',{}))
        self.assertEqual(calls[2],('POST','/v1/sessions/'+sid+'/cancel',{}))
        with self.assertRaises(ClientError): client.start('windows-malware')
        with self.assertRaises(ClientError): client.status('../../secrets')
    def test_redirect_refused(self):
        self.assertIsNone(NoRedirect().redirect_request())

class FakeClient:
    def capabilities(self): return {'sample_execution':False}
    def start(self, profile):
        if profile not in ('windows-preflight','android-preflight'): raise ClientError()
        return {'state':'dispatched'}
    def status(self, sid): return {'state':'dispatched','remote_status':'in_progress'}
    def cancel(self, sid): return {'state':'cancellation_requested'}

class MCPTests(unittest.TestCase):
    def setUp(self): self.client=FakeClient()
    def call(self, method, params=None):
        return handle({'jsonrpc':'2.0','id':1,'method':method,'params':params or {}},self.client)
    def test_initialize_and_list(self):
        self.assertEqual(self.call('initialize')['result']['serverInfo']['name'],'artex-lab-preflight')
        self.assertEqual(self.call('tools/list')['result']['tools'],TOOLS)
    def test_tool_call(self):
        result=self.call('tools/call', {'name':'lab_capabilities'})['result']
        self.assertFalse(result['isError'])
        self.assertFalse(json.loads(result['content'][0]['text'])['sample_execution'])
    def test_unknown_tool_and_extra_arguments(self):
        for params in ({'name':'shell','arguments':{'command':'anything'}},
                       {'name':'lab_preflight_start','arguments':{'profile':'android-preflight','ref':'other'}},
                       {'name':'lab_preflight_start','arguments':{'profile':'windows-malware'}}):
            self.assertTrue(self.call('tools/call',params)['result']['isError'])
    def test_notification_no_response(self):
        self.assertIsNone(handle({'jsonrpc':'2.0','method':'notifications/initialized'},self.client))
    def test_invalid_request(self):
        self.assertEqual(handle([],self.client)['error']['code'],-32600)
        self.assertEqual(self.call('unknown')['error']['code'],-32601)

class BootstrapTests(unittest.TestCase):
    def test_distinct_files_and_permissions(self):
        import os
        from prepare_secrets import prepare
        with tempfile.TemporaryDirectory() as root:
            directory=Path(root)/'secrets'
            state=Path(root)/'state'
            prepare(directory,state,'DUMMY_ONLY_'+'x'*40,os.getuid(),os.getuid(),os.getgid())
            self.assertEqual((directory/'caller-agent').read_text(),(directory/'caller-broker').read_text())
            self.assertNotEqual((directory/'pat').read_text(),(directory/'caller-agent').read_text())
            self.assertEqual((directory/'pat').stat().st_mode & 0o777,0o400)
            with self.assertRaises(ValueError):
                prepare(directory,state,'DUMMY_ONLY_'+'x'*40,os.getuid(),os.getuid(),os.getgid())
    def test_reject_symlink_and_bad_token(self):
        from prepare_secrets import prepare
        with tempfile.TemporaryDirectory() as root:
            real=Path(root)/'real';real.mkdir()
            link=Path(root)/'link';link.symlink_to(real,target_is_directory=True)
            with self.assertRaises(ValueError): prepare(link/'secrets',real/'state','DUMMY_ONLY_'+'x'*40)
            with self.assertRaises(ValueError): prepare(real/'secrets',real/'state','short')

class StdioIntegrationTests(unittest.TestCase):
    def test_stdio_to_authenticated_broker(self):
        import os, subprocess, sys, threading
        import broker
        from transport import BoundedServer
        class FakeGitHub:
            def dispatch(self, profile, sid): pass
        with tempfile.TemporaryDirectory() as root:
            root=Path(root)
            token=root/'caller';token.write_text('DUMMY_CALLER_'+'x'*48);token.chmod(0o600)
            service=broker.Broker(root/'broker.db',FakeGitHub())
            server=BoundedServer(('127.0.0.1',0),broker.handler(service,token.read_text()))
            thread=threading.Thread(target=server.serve_forever);thread.start()
            config=root/'client.json'
            config.write_text(json.dumps({'broker_url':'http://127.0.0.1:'+str(server.server_port),'caller_token_file':str(token)}))
            requests=[{'jsonrpc':'2.0','id':1,'method':'initialize'},
                      {'jsonrpc':'2.0','id':2,'method':'tools/call','params':{'name':'lab_capabilities'}},
                      {'jsonrpc':'2.0','id':3,'method':'tools/call','params':{'name':'lab_preflight_start','arguments':{'profile':'android-preflight'}}}]
            try:
                process=subprocess.run([sys.executable,str(Path(__file__).with_name('mcp_server.py')),'--config',str(config)],
                    input=''.join(json.dumps(value)+'\n' for value in requests),text=True,capture_output=True,timeout=15,
                    env={'PATH':os.environ['PATH'],'PYTHONDONTWRITEBYTECODE':'1'})
                self.assertEqual(process.returncode,0,process.stderr)
                replies=[json.loads(line) for line in process.stdout.splitlines()]
                self.assertEqual(len(replies),3)
                self.assertFalse(replies[1]['result']['isError'])
                self.assertEqual(json.loads(replies[2]['result']['content'][0]['text'])['state'],'dispatched')
                self.assertNotIn(token.read_text(),process.stdout+process.stderr)
            finally:
                server.shutdown();thread.join();server.server_close();service.db.close()

if __name__=='__main__': unittest.main()
