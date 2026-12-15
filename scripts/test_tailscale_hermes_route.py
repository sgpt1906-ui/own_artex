#!/usr/bin/env python3
"""Offline tests for private-only Tailscale Hermes route checks."""
from __future__ import annotations

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from verify_tailscale_hermes_route import MAX_SERVE_STATUS_BYTES, check_config, main


UPSTREAM = "http://172.28.0.20:9120"
HOSTNAME = "artex.example.ts.net"
HOSTPORT = f"{HOSTNAME}:8443"
HTTPS_LISTENER = {"8443": {"HTTPS": True}}
ROUTE = {"Handlers": {"/": {"Proxy": UPSTREAM}}}


def config(*, web=None, tcp=None, funnel=None, services=None, foreground=None):
    return json.dumps({
        "TCP": tcp or {},
        "Web": web or {},
        "AllowFunnel": funnel or {},
        "Services": services or {},
        "Foreground": foreground or {},
    })


class HermesServeRouteTests(unittest.TestCase):
    def test_enabled_private_root_proxy_allows_other_funnel_port(self):
        raw = config(
            web={HOSTPORT: ROUTE},
            tcp=HTTPS_LISTENER,
            funnel={"artex.example.ts.net:443": True, HOSTPORT: False},
        )
        self.assertEqual(check_config(raw, mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME), "PRIVATE_HERMES_SERVE_OK")

    def test_enabled_rejects_funnel_on_8443(self):
        raw = config(web={HOSTPORT: ROUTE}, tcp=HTTPS_LISTENER, funnel={HOSTPORT: True})
        with self.assertRaises(ValueError):
            check_config(raw, mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)

    def test_enabled_rejects_missing_ambiguous_or_wrong_hostname_route(self):
        with self.assertRaises(ValueError):
            check_config(config(), mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)
        with self.assertRaises(ValueError):
            check_config(config(web={HOSTPORT: ROUTE, "other.example.ts.net:8443": ROUTE},
                                tcp=HTTPS_LISTENER), mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)
        with self.assertRaises(ValueError):
            check_config(config(web={"other.example.ts.net:8443": ROUTE}, tcp=HTTPS_LISTENER),
                         mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)

    def test_enabled_rejects_wrong_upstream_and_non_proxy_handler(self):
        wrong = {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9120"}}}
        path = {"Handlers": {"/": {"Path": "/tmp/webapp"}}}
        extra_handler = {"Handlers": {"/": {"Proxy": UPSTREAM, "Text": "unexpected"}}}
        for route in (wrong, path, extra_handler):
            with self.subTest(route=route), self.assertRaises(ValueError):
                check_config(config(web={HOSTPORT: route}, tcp=HTTPS_LISTENER),
                             mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)

    def test_cleanup_is_narrow_and_idempotent(self):
        self.assertEqual(check_config("null", mode="cleanup", upstream=UPSTREAM, hostname=HOSTNAME), "NO_HERMES_ROUTE")
        self.assertEqual(check_config(config(web={HOSTPORT: ROUTE}, tcp=HTTPS_LISTENER),
                                      mode="cleanup", upstream=UPSTREAM, hostname=HOSTNAME), "REMOVE_HERMES_ROUTE")
        self.assertEqual(check_config(config(web={HOSTPORT: ROUTE}, tcp=HTTPS_LISTENER,
                                             funnel={HOSTPORT: True}), mode="cleanup", upstream=UPSTREAM, hostname=HOSTNAME),
                         "REMOVE_HERMES_ROUTE")
        with self.assertRaises(ValueError):
            check_config(config(web={HOSTPORT: {"Handlers": {"/": {"Proxy": "http://elsewhere:80"}}}},
                                tcp=HTTPS_LISTENER), mode="cleanup", upstream=UPSTREAM, hostname=HOSTNAME)
        with self.assertRaises(ValueError):
            check_config(config(funnel={HOSTPORT: True}), mode="cleanup", upstream=UPSTREAM, hostname=HOSTNAME)

    def test_disabled_requires_both_serve_and_funnel_off(self):
        self.assertEqual(check_config(config(), mode="disabled", upstream=UPSTREAM, hostname=HOSTNAME), "HERMES_ROUTE_DISABLED")
        with self.assertRaises(ValueError):
            check_config(config(web={HOSTPORT: ROUTE}), mode="disabled", upstream=UPSTREAM, hostname=HOSTNAME)
        with self.assertRaises(ValueError):
            check_config(config(funnel={HOSTPORT: True}), mode="disabled", upstream=UPSTREAM, hostname=HOSTNAME)

    def test_https_listener_is_required_and_tcp_forward_conflicts_are_rejected(self):
        with self.assertRaises(ValueError):
            check_config(config(web={HOSTPORT: ROUTE}), mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)
        with self.assertRaises(ValueError):
            check_config(config(web={HOSTPORT: ROUTE},
                                tcp={"8443": {"TCPForward": "127.0.0.1:9000"}}),
                         mode="cleanup", upstream=UPSTREAM, hostname=HOSTNAME)
        with self.assertRaises(ValueError):
            check_config(config(tcp={"8443": {"HTTPS": True}}), mode="disabled", upstream=UPSTREAM, hostname=HOSTNAME)

    def test_nested_8443_routes_are_rejected_but_other_ports_are_ignored(self):
        valid = config(web={HOSTPORT: ROUTE}, tcp=HTTPS_LISTENER)
        self.assertEqual(check_config(valid, mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME), "PRIVATE_HERMES_SERVE_OK")

        nested_service = {"TCP": {"8443": {"HTTPS": True}}}
        nested_foreground = {"TCP": {"8443": {"TCPForward": "127.0.0.1:9000"}}}
        for kwargs in ({"services": {"svc:other": nested_service}},
                       {"foreground": {"session": nested_foreground}}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                check_config(config(web={HOSTPORT: ROUTE}, tcp=HTTPS_LISTENER, **kwargs),
                             mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME)

        unrelated_service = {"TCP": {"443": {"HTTPS": True}}}
        self.assertEqual(check_config(config(web={HOSTPORT: ROUTE}, tcp=HTTPS_LISTENER,
                                             services={"svc:other": unrelated_service}),
                                      mode="enabled", upstream=UPSTREAM, hostname=HOSTNAME), "PRIVATE_HERMES_SERVE_OK")

    def test_malformed_or_unexpected_json_fails_closed(self):
        malformed = ("not-json", "[]", '{"Web": []}', '{"TCP": []}',
                     '{"AllowFunnel": []}', '{"AllowFunnel": {"host:8443": "true"}}')
        for raw in malformed:
            for mode in ("cleanup", "enabled", "disabled"):
                with self.subTest(raw=raw, mode=mode), self.assertRaises(ValueError):
                    check_config(raw, mode=mode, upstream=UPSTREAM, hostname=HOSTNAME)

    def test_cli_rejects_oversized_status_without_echoing_it(self):
        raw = "{}" + " " * MAX_SERVE_STATUS_BYTES
        output = StringIO()
        with patch("sys.argv", ["verify_tailscale_hermes_route.py", "--mode", "disabled",
                                 "--upstream", UPSTREAM, "--hostname", HOSTNAME]), patch("sys.stdin", StringIO(raw)), \
                redirect_stdout(output):
            self.assertEqual(main(), 1)
        self.assertEqual(output.getvalue(), "HERMES_ROUTE_CHECK_FAILED\n")


if __name__ == "__main__":
    unittest.main()
