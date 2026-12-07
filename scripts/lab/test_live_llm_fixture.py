"""No actual key/network: admission and once-only LLM fixture wiring."""
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

import live_llm_fixture

class LiveFixtureContract(unittest.TestCase):
    def bootstrap(self,fail_send=False):
        self.calls=[];self.profiles=[]
        def profile(auth,body,key,activate):
            self.profiles.append((body,key,activate));return '1'
        def request(method,path,body=None,**kwargs):
            self.calls.append((method,path,body))
            if path=='/api/conversations':return 200,{'id':1}
            if method=='POST' and path.endswith('/messages'):
                if fail_send:raise OSError('injected response-lost send')
                return 202,{'status':'accepted'}
            if method=='GET':return 200,{'running':False,'items':[]}
            return 200,{}
        return SimpleNamespace(upsert_profile=profile,request=request)
    def commands(self,*args,**kwargs):
        self.assertNotIn('GENERATED-DUMMY-KEY',str(args)+str(kwargs))
        if not hasattr(self,'seeded'):
            self.seeded=True
            return SimpleNamespace(stdout=json.dumps({'session_id':str(uuid.uuid4()),'blob_id':str(uuid.uuid4())}).encode())
        return SimpleNamespace(stdout=b'OWNED FIXTURE VERIFICATION ONLY')
    def test_key_only_enters_trusted_profile_not_controller_or_prompt(self):
        bootstrap=self.bootstrap()
        with patch.dict(os.environ,{'NUMES_API_KEY':'GENERATED-DUMMY-KEY'}),patch('live_llm_fixture.command',side_effect=self.commands):
            live_llm_fixture.exercise(bootstrap,'dummy-auth','owned-app','owned-controller')
            self.assertNotIn('NUMES_API_KEY',os.environ)
        self.assertEqual(self.profiles[0][1],'GENERATED-DUMMY-KEY')
        profile=self.profiles[0][0]
        self.assertEqual(profile['rate_per_minute'],2)
        self.assertEqual(profile['retry']['connect'],{'attempts':2,'interval_ms':65000})
        self.assertEqual(profile['retry']['stream']['attempts'],1)
        self.assertEqual(profile['retry']['empty']['attempts'],1)
        self.assertNotIn('GENERATED-DUMMY-KEY',str(self.calls))
        self.assertEqual(sum(method=='POST' and path.endswith('/messages') for method,path,_ in self.calls),1)
    def test_existing_backup_keys_stay_out_of_worker_commands_and_prompt(self):
        bootstrap=self.bootstrap()
        extra=json.dumps([{'api_key':'GENERATED-BACKUP-KEY','model':'owned-configured-model'}])
        with patch.dict(os.environ,{'NUMES_API_KEY':'GENERATED-DUMMY-KEY','EXTRA_API_KEYS_JSON':extra}),patch('live_llm_fixture.command',side_effect=self.commands):
            live_llm_fixture.exercise(bootstrap,'dummy-auth','owned-app','owned-controller')
            self.assertNotIn('EXTRA_API_KEYS_JSON',os.environ)
        self.assertEqual(len(self.profiles),2);self.assertEqual(self.profiles[1][1],'GENERATED-BACKUP-KEY')
        self.assertNotIn('GENERATED-BACKUP-KEY',str(self.calls))
    def test_uncertain_non_idempotent_turn_is_never_resent(self):
        bootstrap=self.bootstrap(fail_send=True)
        with patch.dict(os.environ,{'NUMES_API_KEY':'GENERATED-DUMMY-KEY'}),patch('live_llm_fixture.command',side_effect=self.commands):
            with self.assertRaises(OSError):live_llm_fixture.exercise(bootstrap,'dummy-auth','owned-app','owned-controller')
        self.assertEqual(sum(method=='POST' and path.endswith('/messages') for method,path,_ in self.calls),1)
    def test_missing_key_fails_before_profile_or_conversation(self):
        bootstrap=self.bootstrap()
        with patch.dict(os.environ,{'NUMES_API_KEY':''}):
            with self.assertRaises(ValueError):live_llm_fixture.exercise(bootstrap,'dummy-auth','owned-app','owned-controller')
        self.assertEqual(self.calls,[]);self.assertEqual(self.profiles,[])

class GitHubProbeContract(unittest.TestCase):
    def test_probe_is_single_small_nonstream_request_and_releases_only_classification(self):
        import io,contextlib
        from unittest.mock import MagicMock
        response=MagicMock();response.status=200
        response.read.return_value=json.dumps({'error':{'code':'RateLimitReached','message':'GENERATED-PRIVATE-DIAGNOSE per day rate limit'}}).encode()
        response.__enter__.return_value=response
        output=io.StringIO()
        with patch('urllib.request.urlopen',return_value=response) as send,contextlib.redirect_stdout(output):
            live_llm_fixture.github_inference_probe('GENERATED-PROBE-KEY',{'model':'openai/gpt-4.1-mini'})
        self.assertEqual(send.call_count,1)
        request=send.call_args.args[0];body=json.loads(request.data)
        self.assertEqual(request.full_url,'https://models.github.ai/inference/chat/completions')
        self.assertIs(body['stream'],False);self.assertEqual(body['max_tokens'],32)
        text=output.getvalue()
        self.assertNotIn('GENERATED-PROBE-KEY',text);self.assertNotIn('GENERATED-PRIVATE-DIAGNOSE',text)
        self.assertIn('"daily_quota": true',text);self.assertIn('"has_error_envelope": true',text)
        self.assertIn('"rate_limit_envelope": true',text)
        self.assertIn('"tiny_inference_ready": false',text)

if __name__=='__main__':unittest.main()
