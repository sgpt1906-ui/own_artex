"""Authored build-only independent-peer contracts; no real network calls."""
import json
import socket
import ssl
import unittest
from unittest.mock import MagicMock,patch

from session_peer_probe import collect,origin


class PeerProbeContracts(unittest.TestCase):
    def test_only_canonical_private_serve_origins(self):
        self.assertEqual(origin('https://node.private.ts.net'),('node.private.ts.net',443,True))
        self.assertEqual(origin('http://node-http.private.ts.net'),('node-http.private.ts.net',80,False))
        for value in ('https://example.com','https://node.private.ts.net:8793','https://name:password@node.private.ts.net',
                      'https://node.private.ts.net/private','http://127.0.0.1','https://node.private.ts.net?token=private'):
            with self.subTest(value=value),self.assertRaises(ValueError):origin(value)
    def test_dns_failure_does_not_claim_acl_or_browser_failure(self):
        with patch('session_peer_probe.socket.getaddrinfo',side_effect=socket.gaierror()):
            result=collect('https://node.private.ts.net')
        self.assertEqual(result['category'],'peer_dns_unavailable')
        self.assertFalse(result['phone_browser_verified']);self.assertFalse(result['access_policy_audited'])
        self.assertNotIn('private.ts.net',json.dumps(result))
    def test_non_tailnet_resolution_never_connects(self):
        with patch('session_peer_probe.socket.getaddrinfo',return_value=[(None,None,None,None,('127.0.0.1',443))]),patch('session_peer_probe.socket.create_connection') as connect:
            result=collect('https://node.private.ts.net')
        connect.assert_not_called();self.assertEqual(result['category'],'peer_dns_not_exclusively_tailnet')
    def test_tls_error_is_not_silently_downgraded(self):
        context=MagicMock();context.wrap_socket.side_effect=ssl.SSLError('private certificate detail')
        with patch('session_peer_probe.socket.getaddrinfo',return_value=[(None,None,None,None,('100.100.1.1',443))]),patch('session_peer_probe.socket.create_connection'),patch('session_peer_probe.ssl.create_default_context',return_value=context):
            result=collect('https://node.private.ts.net')
        self.assertTrue(result['tcp_connected']);self.assertFalse(result['tls_verified'])
        self.assertEqual(result['category'],'peer_tls_handshake_failed')
        self.assertNotIn('private certificate detail',json.dumps(result))
    def test_ready_peer_http_is_not_phone_or_browser_attestation(self):
        connection=MagicMock();connection.getresponse.return_value.status=200
        with patch('session_peer_probe.socket.getaddrinfo',return_value=[(None,None,None,None,('100.100.1.1',80))]),patch('session_peer_probe.socket.create_connection') as connect,patch('session_peer_probe.http.client.HTTPConnection',return_value=connection):
            result=collect('http://node-http.private.ts.net')
        self.assertEqual(connect.call_count,2)
        self.assertEqual(result['category'],'peer_private_http_ready')
        self.assertFalse(result['tls_verified']);self.assertFalse(result['phone_browser_verified'])
        self.assertFalse(result['browser_rendering_verified']);self.assertFalse(result['authentication_audited'])
        for call in connect.call_args_list:self.assertEqual(call.args[0],('100.100.1.1',80))


if __name__=='__main__':unittest.main()
