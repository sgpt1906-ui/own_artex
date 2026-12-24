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
