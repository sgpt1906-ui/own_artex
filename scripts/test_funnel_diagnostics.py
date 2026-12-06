import importlib.util
import ipaddress
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('funnel',Path(__file__).with_name('funnel_diagnostics.py'))
funnel = importlib.util.module_from_spec(spec); spec.loader.exec_module(funnel)

class FunnelTests(unittest.TestCase):
    def test_dns_classes_without_identity(self):
        values = funnel.addresses('100.101.102.103 STREAM private.example.ts.net\n100.101.102.103 DGRAM\n8.8.8.8 STREAM\n2606:4700:4700::1111 STREAM\n')
        result = funnel.classify(values)
        self.assertEqual(result['dns_addresses'],3)
        self.assertTrue(result['tailnet_ipv4'])
        self.assertTrue(result['ipv4_public'])
        self.assertTrue(result['ipv6_public'])
        self.assertNotIn('100.101.102.103',json.dumps(result))
    def test_status_summary_no_names_or_urls(self):
        result = funnel.config_summary(json.dumps({'AllowFunnel':{'private.example.ts.net:443':True},'Web':{'secret':{}},'TCP':{'443':{}}}))
        self.assertTrue(result['funnel_enabled'])
        self.assertTrue(result['web_configured'])
        self.assertNotIn('private',json.dumps(result))
        self.assertNotIn('secret',json.dumps(result))
    def test_malformed_status(self):
        for raw in ('[]','not json','null'):
            self.assertFalse(funnel.config_summary(raw)['funnel_status_readable'])
    def test_log_summary_redacts_everything_but_fixed_categories(self):
        result = funnel.log_summary('private.example.ts.net secret-token error getting cert rate limit')
        self.assertTrue(result['log_mentions_rate_limit'])
        self.assertTrue(result['log_mentions_certificate_failure'])
        self.assertNotIn('secret-token',json.dumps(result))
        self.assertNotIn('private.example',json.dumps(result))
    def test_normal_derp_connect_log_is_not_error(self):
        result = funnel.log_summary('derphttp.Client.Connect: connecting to private-relay')
        self.assertTrue(result['log_mentions_derp_activity'])
        self.assertFalse(result['log_mentions_derp_error'])
        result = funnel.log_summary('derphttp.Client.Connect: private-relay connection failed')
        self.assertTrue(result['log_mentions_derp_error'])
        self.assertNotIn('private-relay',json.dumps(result))
    def test_missing_addresses(self):
        self.assertEqual(funnel.tcp([],4),'no_address')
        self.assertEqual(funnel.addresses('not-an-ip\n'),[])

if __name__ == '__main__': unittest.main()
