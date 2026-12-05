import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer

HERE = Path(__file__).parent

def module(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

broker = module('broker')
preflight = module('preflight')

class FakeGitHub:
    def __init__(self, error=None):
        self.calls = []
        self.error = error
    def find_run(self, profile, session_id):
        return None
    def cancel(self, run_id):
        raise AssertionError("uncorrelated cancellation")
    def dispatch(self, profile, session_id):
        self.calls.append((profile, session_id))
        if self.error:
            raise self.error

class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'state.db'
        self.github = FakeGitHub()
        self.broker = broker.Broker(self.path, self.github)
        self.sid = str(uuid.uuid4())
    def tearDown(self):
        self.broker.db.close()
        self.temp.cleanup()
    def submit(self, **extra):
        return self.broker.submit({'session_id': self.sid, 'profile': 'android-preflight', **extra})
    def test_dispatch_and_idempotency(self):
        self.assertEqual(self.submit()['state'], 'dispatched')
        self.assertEqual(self.submit()['state'], 'dispatched')
        self.assertEqual(len(self.github.calls), 1)
    def test_profile_conflict(self):
        self.submit()
        with self.assertRaises(broker.Rejected):
            self.submit(profile='windows-preflight')
    def test_cannot_override_policy_or_send_sample(self):
        for field in ('repository', 'ref', 'workflow', 'sample', 'url', 'command', 'token'):
            with self.subTest(field=field), self.assertRaises(broker.Rejected):
                self.submit(**{field: 'injected'})
        self.assertEqual(self.github.calls, [])
    def test_unknown_execution_profile_disabled(self):
        for profile in ('windows-malware', 'android-exec', '../run-artex.yml', [], None):
            with self.subTest(profile=profile), self.assertRaises(broker.Rejected):
                self.submit(profile=profile)
    def test_opaque_id_validation(self):
        for value in ('private.exe', 'a'*64, str(uuid.uuid1()), self.sid.upper(), '../secret', None):
            with self.subTest(value=value), self.assertRaises(broker.Rejected):
                self.submit(session_id=value)
    def test_uncertain_dispatch_never_automatically_retries(self):
        self.github.error = TimeoutError('SENSITIVE UPSTREAM OUTPUT')
        self.assertEqual(self.submit()['state'], 'uncertain')
        self.assertNotIn('SENSITIVE', json.dumps(self.submit()))
        self.assertEqual(len(self.github.calls), 1)
    def test_rejection_is_sanitized_and_not_retried(self):
        self.github.error = broker.Rejected('SECRET')
        self.assertEqual(self.submit()['state'], 'rejected')
        self.submit()
        self.assertEqual(len(self.github.calls), 1)
    def test_restart_marks_inflight_uncertain(self):
        self.broker.db.execute('INSERT INTO sessions(id,profile,state,created) VALUES (?,?,?,?)', (self.sid, 'android-preflight', 'dispatching', 0))
        self.broker.db.commit()
        self.broker.db.close()
        self.broker = broker.Broker(self.path, self.github)
        self.assertEqual(self.submit()['state'], 'uncertain')
        self.assertEqual(self.github.calls, [])
    def test_rate_guard(self):
        self.broker.limit = 1
        self.submit()
        with self.assertRaises(broker.Rejected):
            self.submit(session_id=str(uuid.uuid4()))
    def test_simultaneous_duplicate(self):
        threads = [threading.Thread(target=self.submit) for _ in range(8)]
        for thread in threads: thread.start()
        for thread in threads: thread.join()
        self.assertEqual(len(self.github.calls), 1)
    def test_secret_permissions(self):
        path = Path(self.temp.name) / 'secret'
        path.write_text('not-a-real-token')
        path.chmod(0o644)
        with self.assertRaises(broker.Rejected): broker.read_secret(path)
        path.chmod(0o600)
        self.assertEqual(broker.read_secret(path), 'not-a-real-token')
        link = path.with_name('link')
        link.symlink_to(path)
        with self.assertRaises(broker.Rejected): broker.read_secret(link)
    def test_policy_is_narrow(self):
        path = Path(self.temp.name) / 'policy'
        data = {'repository':'owner/repo', 'ref':'main', 'max_dispatches_per_hour':20}
        path.write_text(json.dumps(data))
        self.assertEqual(broker.load_policy(path), data)
        for changes in ({'ref':'untrusted'}, {'repository':'https://evil.example'}, {'max_dispatches_per_hour':True}, {'extra':'value'}):
            path.write_text(json.dumps({**data, **changes}))
            with self.assertRaises(broker.Rejected): broker.load_policy(path)

class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.broker = broker.Broker(Path(self.temp.name)/'state.db', FakeGitHub())
        self.token = 'x'*48
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), broker.handler(self.broker, self.token))
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.base = 'http://127.0.0.1:' + str(self.server.server_port)
    def tearDown(self):
        self.server.shutdown(); self.thread.join(); self.server.server_close()
        self.broker.db.close(); self.temp.cleanup()
    def request(self, path, data=None, token=None):
        headers = {'Authorization':'Bearer '+(self.token if token is None else token), 'Content-Type':'application/json'}
        req = urllib.request.Request(self.base+path, data, headers)
        try:
            with urllib.request.urlopen(req) as response: return response.status, json.load(response)
        except urllib.error.HTTPError as exc:
            return exc.code, json.load(exc)
    def test_auth_and_capabilities(self):
        self.assertEqual(self.request('/v1/capabilities', token='wrong')[0], 401)
        code, data = self.request('/v1/capabilities')
        self.assertEqual(code, 200)
        self.assertFalse(data['sample_execution'])
    def test_submit_and_status(self):
        sid = str(uuid.uuid4())
        code, data = self.request('/v1/sessions', json.dumps({'session_id':sid, 'profile':'windows-preflight'}).encode())
        self.assertEqual(code, 202)
        self.assertEqual(self.request('/v1/sessions/'+sid)[1], data)
    def test_refresh_and_uncorrelated_cancel(self):
        sid=str(uuid.uuid4())
        self.request('/v1/sessions',json.dumps({'session_id':sid,'profile':'android-preflight'}).encode())
        self.assertEqual(self.request('/v1/sessions/'+sid+'/refresh',b'{}')[0],202)
        self.assertEqual(self.request('/v1/sessions/'+sid+'/cancel',b'{}')[0],400)
    def test_invalid_and_oversized_body(self):
        self.assertEqual(self.request('/v1/sessions', b'not json')[0], 400)
        self.assertEqual(self.request('/v1/sessions', b'x'*5000)[0], 400)
        self.assertEqual(self.request('/v1/sessions', b'{"token":"SECRET"}')[0], 400)
    def test_duplicate_and_nonfinite_json_rejected(self):
        sid = str(uuid.uuid4())
        bodies = [
            ('{"session_id":"'+sid+'","profile":"windows-preflight","profile":"android-preflight"}').encode(),
            b'{"session_id":NaN,"profile":"android-preflight"}',
            b'['*1500+b']'*1500,
        ]
        for body in bodies:
            with self.subTest(body_length=len(body)):
                self.assertEqual(self.request('/v1/sessions', body)[0], 400)
        self.assertEqual(self.broker.github.calls, [])

    def test_ambiguous_content_length_rejected(self):
        import socket
        body = b'{}'
        with socket.create_connection(self.server.server_address, timeout=3) as connection:
            connection.sendall((
                'POST /v1/sessions HTTP/1.0\r\n'
                'Authorization: Bearer '+self.token+'\r\n'
                'Content-Type: application/json\r\n'
                'Content-Length: 2\r\nContent-Length: 2\r\n\r\n').encode()+body)
            response = connection.recv(4096)
        self.assertIn(b'400', response.split(b'\r\n', 1)[0])
        self.assertEqual(self.broker.github.calls, [])

    def test_no_generic_proxy(self):
        self.assertEqual(self.request('/repos/owner/repo/actions')[0], 404)
        self.assertEqual(self.request('/v1/sessions/../../secrets')[0], 400)

class PreflightTests(unittest.TestCase):
    def good(self):
        return {'os':'Linux','architecture':'x86_64','cpu_count':4,'memory_total_bytes':16*1024**3,'disk_free_bytes':88*1024**3,'kvm_create_vm':True}
    def test_android_requirements(self):
        self.assertEqual(preflight.requirements('android-preflight', self.good()), [])
        data = self.good(); data['kvm_create_vm'] = False
        self.assertIn('kvm', preflight.requirements('android-preflight', data))
    def test_windows_does_not_require_kvm(self):
        data = self.good(); data.update(os='Windows', architecture='AMD64', kvm_create_vm=False)
        self.assertEqual(preflight.requirements('windows-preflight', data), [])
    def test_capacity_failure(self):
        data = self.good(); data.update(cpu_count=2, disk_free_bytes=1, memory_total_bytes=1)
        self.assertEqual(preflight.requirements('android-preflight', data), ['cpu','memory','disk'])


class RemoteControlTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.github = FakeGitHub()
        self.github.remote = None
        self.github.cancelled = []
        self.github.find_run = lambda profile, sid: self.github.remote
        self.github.cancel = lambda run_id: self.github.cancelled.append(run_id)
        self.broker = broker.Broker(Path(self.temp.name)/'state.db',self.github)
        self.sid = str(uuid.uuid4())
        self.broker.submit({'session_id':self.sid,'profile':'android-preflight'})
    def tearDown(self):
        self.broker.db.close();self.temp.cleanup()
    def test_cannot_cancel_uncorrelated_session(self):
        with self.assertRaises(broker.Rejected): self.broker.cancel(self.sid)
        self.assertEqual(self.github.cancelled,[])
    def test_correlate_and_cancel_only_owned_run(self):
        self.github.remote = {'run_id':123,'remote_status':'in_progress','conclusion':None}
        self.assertEqual(self.broker.refresh(self.sid)['run_id'],123)
        self.assertEqual(self.broker.cancel(self.sid)['state'],'cancellation_requested')
        self.assertEqual(self.github.cancelled,[123])
    def test_unknown_session_cannot_cancel(self):
        with self.assertRaises(broker.Rejected): self.broker.cancel(str(uuid.uuid4()))
        self.assertEqual(self.github.cancelled,[])
    def test_completed_not_cancelled(self):
        self.github.remote = {'run_id':123,'remote_status':'completed','conclusion':'success'}
        self.assertEqual(self.broker.cancel(self.sid)['conclusion'],'success')
        self.assertEqual(self.github.cancelled,[])
    def test_remote_identity_cannot_change(self):
        self.github.remote = {'run_id':123,'remote_status':'in_progress','conclusion':None}
        self.broker.refresh(self.sid)
        self.github.remote = {'run_id':456,'remote_status':'in_progress','conclusion':None}
        with self.assertRaises(broker.Rejected): self.broker.cancel(self.sid)
        self.assertEqual(self.github.cancelled,[])

class GitHubPolicyTests(unittest.TestCase):
    def test_dispatch_endpoint_payload_and_scope(self):
        github = broker.GitHub('owner/labs','main','DUMMY')
        seen=[]
        def request(method,path,payload=None):
            seen.append((method,path,payload));return 204,None
        github._request=request
        sid=str(uuid.uuid4())
        github.dispatch('windows-preflight',sid)
        self.assertEqual(seen,[('POST','/actions/workflows/lab-preflight.yml/dispatches',
                               {'ref':'main','inputs':{'session_id':sid,'profile':'windows-preflight'}})])
    def test_find_filters_title_event_and_branch(self):
        github=broker.GitHub('owner/labs','main','DUMMY')
        sid=str(uuid.uuid4())
        record={'id':5,'display_title':'Lab preflight '+sid,'event':'workflow_dispatch','head_branch':'main','status':'completed','conclusion':'success',
                'path':'.github/workflows/lab-preflight.yml','actor':{'login':'owner'}}
        for bad in ({'head_branch':'untrusted'}, {'event':'push'}, {'display_title':'other'},
                    {'path':'.github/workflows/other.yml'}, {'actor':{'login':'outsider'}}, {'actor':None}):
            github._request=lambda *args, bad=bad: (200,{'workflow_runs':[{**record,**bad}]})
            self.assertIsNone(github.find_run('android-preflight',sid))
        github._request=lambda *args: (200,{'workflow_runs':[record]})
        self.assertEqual(github.find_run('android-preflight',sid)['run_id'],5)
        github._request=lambda *args: (200,{'workflow_runs':[record,record]})
        with self.assertRaises(broker.Rejected): github.find_run('android-preflight',sid)
    def test_no_redirect(self):
        self.assertIsNone(broker.NoRedirect().redirect_request(None,None,302,'',{},'https://example.invalid'))

if __name__ == '__main__':
    unittest.main()
