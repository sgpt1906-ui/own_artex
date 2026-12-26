import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alert_notify as an


class ChannelsTest(unittest.TestCase):
    def test_none_configured(self):
        self.assertEqual(an.configured_channels({}), [])

    def test_webhook(self):
        self.assertEqual(an.configured_channels({"ARTEX_ALERT_WEBHOOK_URL": "https://x.example/h"}), ["webhook"])

    def test_telegram_needs_both(self):
        self.assertEqual(an.configured_channels({"ARTEX_ALERT_TELEGRAM_BOT_TOKEN": "t"}), [])
        env = {"ARTEX_ALERT_TELEGRAM_BOT_TOKEN": "t", "ARTEX_ALERT_TELEGRAM_CHAT_ID": "1"}
        self.assertEqual(an.configured_channels(env), ["telegram"])

    def test_email_needs_host_from_to(self):
        env = {"ARTEX_ALERT_SMTP_HOST": "smtp.example", "ARTEX_ALERT_EMAIL_FROM": "a@x", "ARTEX_ALERT_EMAIL_TO": "b@x"}
        self.assertEqual(an.configured_channels(env), ["email"])

    def test_push_needs_topic(self):
        self.assertEqual(an.configured_channels({"ARTEX_NTFY_TOPIC": "artex-abc123"}), ["push"])


class PushRequestTest(unittest.TestCase):
    def test_build_request_defaults(self):
        url, headers, body = an.build_push_request("Session failed", "restore broke", "error",
                                                   {"ARTEX_NTFY_TOPIC": "artex-abc123"})
        self.assertEqual(url, "https://ntfy.sh/artex-abc123")
        self.assertEqual(headers["Title"], "Session failed")
        self.assertEqual(headers["Priority"], "4")
        self.assertIn("rotating_light", headers["Tags"])
        self.assertNotIn("Authorization", headers)
        self.assertIn(b"restore broke", body)

    def test_build_request_self_hosted_with_token(self):
        env = {"ARTEX_NTFY_TOPIC": "t1", "ARTEX_NTFY_BASE_URL": "http://ntfy.local:8080/",
               "ARTEX_NTFY_TOKEN": "tk_123"}
        url, headers, _ = an.build_push_request("Fix ✓ éè", "x", "critical", env)
        self.assertEqual(url, "http://ntfy.local:8080/t1")
        self.assertEqual(headers["Priority"], "5")
        self.assertEqual(headers["Authorization"], "Bearer tk_123")
        # Title header must stay ASCII/latin-1 safe.
        headers["Title"].encode("ascii")

    def test_send_alert_push_channel(self):
        captured = {}

        class FakeResp:
            def read(self, n):
                return b"ok"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_urlopen(req, timeout=15):
            captured["url"] = req.full_url
            captured["headers"] = dict(req.header_items())
            captured["body"] = req.data
            return FakeResp()

        env = {"ARTEX_NTFY_TOPIC": "artex-xyz"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(an.urllib.request, "urlopen", fake_urlopen):
            ok = an.send_alert("Down", "it broke", None, "critical")
        self.assertEqual(ok, ["push"])
        self.assertEqual(captured["url"], "https://ntfy.sh/artex-xyz")
        self.assertEqual(captured["headers"].get("Title"), "Down")
        self.assertIn(b"it broke", captured["body"])


class SendTest(unittest.TestCase):
    def test_no_channels_returns_empty_and_never_raises(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(an.send_alert("t", "m"), [])

    def test_webhook_payload(self):
        captured = {}
        def fake_post(url, payload, timeout=15):
            captured["url"] = url
            captured["payload"] = payload
        with mock.patch.dict(os.environ, {"ARTEX_ALERT_WEBHOOK_URL": "https://hook.example/x"}, clear=True), \
                mock.patch.object(an, "_post_json", fake_post):
            ok = an.send_alert("Title", "Body", {"phase": "running"})
        self.assertEqual(ok, ["webhook"])
        self.assertEqual(captured["payload"]["title"], "Title")
        self.assertIn("Body", captured["payload"]["text"])
        self.assertEqual(captured["payload"]["status"]["phase"], "running")

    def test_telegram_payload_truncates(self):
        payload = an.build_telegram_payload("99", "x" * 5000)
        self.assertEqual(payload["chat_id"], "99")
        self.assertLessEqual(len(payload["text"]), 4000)


if __name__ == "__main__":
    unittest.main()
