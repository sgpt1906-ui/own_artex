"""Synthetic read-only peer bootstrap; no real network/browser/credentials."""
import contextlib
import io
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import performance_session_peer as peer

class PeerContracts(unittest.TestCase):
    def test_only_fixed_private_parent_is_read_and_password_never_enters_browser(self):
        env={'GITHUB_REPOSITORY':'sgpt1906-ui/own_artex','GITHUB_ACTOR':'sgpt1906-ui','ARTEX_SESSION_PARENT':'123','ARTEX_PARENT_READ_TOKEN':'GENERATED-READ-TOKEN','ARTEX_ADMIN_PASSWORD':'GENERATED-LOGIN-PASSWORD'}
        parent={'path':'.github/workflows/run-artex.yml','status':'in_progress','event':'workflow_dispatch','actor':{'login':'sgpt1906-ui'}}
        urls=[]
        def open_request(request,timeout):
            urls.append(request.full_url)
            self.assertEqual(request.get_header('Host'),'artex-p123-http.owned.ts.net')
            if request.full_url.endswith('/api/auth/login'):
                self.assertEqual(json.loads(request.data)['password'],'GENERATED-LOGIN-PASSWORD');result={'token':'GENERATED-JWT'}
            elif request.full_url.endswith('/api/lab/capabilities'):
                self.assertEqual(json.loads(request.data),{});result={'analysis_agent_key':'binary_mobile_performance','execution_operator_policy':'disposable-performance','dynamic_admission_profiles':['android-network','windows-host'],'dynamic_allocator_active':True,'deterministic_plan_engine':True}
            elif request.full_url.endswith('/api/agents'):result={'agents':[{'key':'binary_mobile_performance'}]}
            else:self.fail('Unexpected live API path')
            class Response:
                def __enter__(self):return self
                def __exit__(self,*args):pass
                def read(self,maximum):return json.dumps(result).encode()
            return Response()
        def command(*args,**kwargs):
            self.assertNotIn('GENERATED-LOGIN-PASSWORD',str(args)+str(kwargs));self.assertNotIn('GENERATED-READ-TOKEN',str(args)+str(kwargs))
            if args[0]=='tailscale':return SimpleNamespace(stdout=json.dumps({'Self':{'DNSName':'peer.owned.ts.net.'}}).encode())
            self.assertEqual(args[0],'docker');self.assertEqual(json.loads(kwargs['input'])['token'],'GENERATED-JWT')
            self.assertEqual(json.loads(kwargs['input'])['origin'],'http://artex-p123-http.owned.ts.net')
            self.assertEqual(json.loads(kwargs['input'])['address'],'100.64.1.2')
            return SimpleNamespace(stdout=b'OWNED READ ONLY BROWSER TEST')
        output=io.StringIO()
        with patch.dict(os.environ,env,clear=True),patch.object(peer.GitHub,'_request',return_value=(200,parent)) as get,patch.object(peer,'command',side_effect=command),patch('socket.gethostbyname',return_value='100.64.1.2') as resolve,patch('socket.create_connection') as connect,patch.object(peer.time,'monotonic',side_effect=[0,590,590,610]),patch('urllib.request.build_opener',return_value=SimpleNamespace(open=open_request)),contextlib.redirect_stdout(output):
            peer.main()
            self.assertNotIn('ARTEX_ADMIN_PASSWORD',os.environ);self.assertNotIn('ARTEX_PARENT_READ_TOKEN',os.environ)
        resolve.assert_called_once_with('artex-p123-http.owned.ts.net')
        get.assert_called_once_with('GET','/actions/runs/123')
        self.assertEqual(len(urls),3);self.assertTrue(all(url.startswith('http://100.64.1.2/api/') for url in urls))
        self.assertNotIn('GENERATED-JWT',output.getvalue());self.assertNotIn('GENERATED-LOGIN-PASSWORD',output.getvalue())
    def test_parent_input_cannot_choose_an_address_or_api_path(self):
        with patch.dict(os.environ,{'ARTEX_SESSION_PARENT':'123/other'},clear=True),patch.object(peer.GitHub,'_request') as get:
            with self.assertRaises(ValueError):peer.main()
        get.assert_not_called()

if __name__=='__main__':unittest.main()
