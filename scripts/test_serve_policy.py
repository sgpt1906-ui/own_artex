"""No credentials/network: reject stale public or broadened Serve exposure."""
import copy
import json
from pathlib import Path
import subprocess
import unittest
from serve_policy import validate

HOST='fixture.example.ts.net'
TARGET='http://172.28.0.20:8787'

def config():return {'TCP':{'443':{'HTTPS':True}},'Web':{HOST+':443':{'Handlers':{'/':{'Proxy':TARGET}}}}}

class PrivateServe(unittest.TestCase):
    def test_exact_private_proxy(self):
        result=validate(config(),HOST,TARGET)
        self.assertTrue(result['private_serve_config_verified']);self.assertFalse(result['tailnet_acl_verified'])
    def test_public_flag_rejected(self):
        for value in (True,1,'false',None):
            data=config();data['AllowFunnel']={HOST+':443':value}
            with self.subTest(value=value),self.assertRaises(ValueError):validate(data,HOST,TARGET)
    def test_https_boolean_is_not_coerced_from_integer(self):
        data=config();data['TCP']['443']['HTTPS']=1
        with self.assertRaises(ValueError):validate(data,HOST,TARGET)
    def test_explicit_public_disabled(self):
        data=config();data['AllowFunnel']={HOST+':443':False};validate(data,HOST,TARGET)
    def test_extra_listener_host_handler_and_unknown_shape(self):
        mutations=[lambda d:d['TCP'].update({'80':{'HTTP':True}}),
                   lambda d:d['Web'].update({'other.example.ts.net:443':d['Web'][HOST+':443']}),
                   lambda d:d['Web'][HOST+':443']['Handlers'].update({'/files':{'Path':'/private'}}),
                   lambda d:d.update({'Foreground':{'session':config()}}),lambda d:d.update({'Unknown':True})]
        for mutation in mutations:
            data=copy.deepcopy(config());mutation(data)
            with self.subTest(data=data),self.assertRaises(ValueError):validate(data,HOST,TARGET)
    def test_wrong_upstream_and_identity_rejected(self):
        with self.assertRaises(ValueError):validate(config(),HOST,'http://127.0.0.1:22')
        with self.assertRaises(ValueError):validate(config(),'untrusted.invalid',TARGET)
    def test_http_is_explicit_and_cannot_be_confused_with_https(self):
        data={'TCP':{'80':{'HTTP':True}},'Web':{HOST+':80':{'Handlers':{'/':{'Proxy':TARGET}}}}}
        result=validate(data,HOST,TARGET,'http')
        self.assertEqual(result['transport'],'http');self.assertFalse(result['tls_reachability_verified'])
        with self.assertRaises(ValueError):validate(data,HOST,TARGET)
        with self.assertRaises(ValueError):validate(config(),HOST,TARGET,'http')
        data['AllowFunnel']={HOST+':80':True}
        with self.assertRaises(ValueError):validate(data,HOST,TARGET,'http')
    def test_cli_never_emits_private_identity(self):
        command=['python3',str(Path(__file__).with_name('serve_policy.py')),'--hostname',HOST,'--target',TARGET]
        for data,expected in ((config(),0),({'Web':{HOST:{}}},1)):
            result=subprocess.run(command,input=json.dumps(data),capture_output=True,text=True)
            self.assertEqual(result.returncode,expected)
            self.assertNotIn(HOST,result.stdout+result.stderr);self.assertNotIn(TARGET,result.stdout+result.stderr)

if __name__=='__main__':unittest.main()
