"""Harmless public-probe control flow with all external commands mocked."""
import contextlib
import io
import json
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import funnel_host_fixture as fixture

class FunnelWarmup(unittest.TestCase):
    def exercise(self,timeout=False):
        calls=[]
        def command(args,timeout=20):
            calls.append(args)
            value=b''
            if args[:2]==['tailscale','status']:
                value=json.dumps({'Self':{'DNSName':'generated-fixture.example.ts.net','Online':True}}).encode()
            elif args[0]=='dig':value=b'1.1.1.1\n'
            elif args[0]=='curl':value=b'200' if args[-1].endswith('/api/ready') else b'401'
            elif args[:3]==['sudo','tailscale','cert'] and self.cert_timeout:raise subprocess.TimeoutExpired('fixture',90)
            return SimpleNamespace(returncode=0,stdout=value,stderr=b'')
        self.cert_timeout=timeout
        with patch.dict('os.environ',{'FIXTURE_PREFETCH_CERTIFICATE':'true'}),patch.object(fixture,'command',side_effect=command),contextlib.redirect_stdout(io.StringIO()) as output:
            fixture.main()
        certificates=[args for args in calls if args[:3]==['sudo','tailscale','cert']]
        self.assertEqual(len(certificates),1)
        self.assertIn('"ready": true',output.getvalue())
        self.assertEqual(calls[-1],['sudo','tailscale','funnel','--https=443','off'])
        return output.getvalue()
    def test_warmup_before_public_probe(self):
        self.assertIn('"certificate_warmup_succeeded": true',self.exercise())
    def test_timeout_does_not_retry_certificate_or_switch_to_serve(self):
        self.assertIn('"certificate_warmup_timeout": true',self.exercise(timeout=True))

if __name__=='__main__':unittest.main()
