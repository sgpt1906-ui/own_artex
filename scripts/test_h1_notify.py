"""Tests for the h1 tool's Slack reporting (notify_slack + submit gating).

Runs h1.py as a subprocess with a stub HackerOne token and a local
webhook sink; no external network is involved (dry-run paths only).
"""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
H1 = ROOT / "scripts" / "powerup-tools" / "h1.py"


class _Handler(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        type(self).received.append(json.loads(body or b"{}"))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class H1NotifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def setUp(self):
        _Handler.received = []
        self.env = {
            **os.environ,
            "HACKERONE_API_USERNAME": "tester",
            "HACKERONE_API_TOKEN": "dummy",
            "H1_STATE_DIR": self.tmp.name,
            "ARTEX_ALERT_WEBHOOK_URL": f"http://127.0.0.1:{self.port}/hook",
        }
        self.env.pop("ARTEX_SLACK_WEBHOOK_URL", None)

    def run_h1(self, payload, env=None):
        proc = subprocess.run(
            [sys.executable, str(H1)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env=env or self.env,
            timeout=60,
        )
        return json.loads(proc.stdout)

    def test_notify_slack_posts_with_mention(self):
        out = self.run_h1({
            "action": "notify_slack",
            "title": "Need OTP",
            "message": "login blocked for task 29",
            "mention": True,
        })
        self.assertTrue(out["slack_configured"])
        self.assertTrue(out["slack_posted"])
        self.assertEqual(len(_Handler.received), 1)
        text = _Handler.received[0]["text"]
        self.assertIn("<!channel>", text)
        self.assertIn("Need OTP", text)
        self.assertIn("login blocked for task 29", text)

    def test_submit_dry_run_does_not_post(self):
        out = self.run_h1({
            "action": "submit",
            "handle": "xai",
            "title": "Test finding",
            "vulnerability_information": "steps to reproduce the issue in detail here",
            "impact": "account takeover",
            "severity_rating": "high",
            "weakness_id": 1,
            "structured_scope_id": 2,
        })
        self.assertTrue(out.get("dry_run"))
        self.assertEqual(_Handler.received, [])

    def test_notify_slack_unconfigured_is_graceful(self):
        env = {**self.env}
        env.pop("ARTEX_ALERT_WEBHOOK_URL")
        out = self.run_h1(
            {"action": "notify_slack", "title": "x", "message": "y"}, env=env
        )
        self.assertFalse(out["slack_configured"])
        self.assertFalse(out["slack_posted"])
        self.assertEqual(_Handler.received, [])


if __name__ == "__main__":
    unittest.main()
