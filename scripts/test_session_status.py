import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import session_status as ss


class ParseValueTest(unittest.TestCase):
    def test_types(self):
        self.assertIs(ss.parse_value("true"), True)
        self.assertIs(ss.parse_value("false"), False)
        self.assertEqual(ss.parse_value("42"), 42)
        self.assertEqual(ss.parse_value("2.5"), 2.5)
        self.assertIsNone(ss.parse_value("null"))
        self.assertEqual(ss.parse_value("running"), "running")
        self.assertEqual(ss.parse_value('{"a":1}'), {"a": 1})


class StatusFileTest(unittest.TestCase):
    def test_roundtrip_and_errors_cap(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "status.json"
            st = ss.load_status(path)
            st["phase"] = "running"
            for i in range(ss.MAX_ERRORS + 5):
                ss.append_error(st, f"err-{i}")
            ss.save_status(path, st)
            loaded = ss.load_status(path)
            self.assertEqual(loaded["phase"], "running")
            self.assertEqual(len(loaded["errors"]), ss.MAX_ERRORS)
            self.assertEqual(loaded["last_error"], f"err-{ss.MAX_ERRORS + 4}")

    def test_h1_fields(self):
        with tempfile.TemporaryDirectory() as td:
            hp = Path(td) / "health.json"
            hp.write_text(json.dumps({
                "h1_verdict": "hacker_token_ok",
                "programs": {"a": {}, "b": {}},
                "sync_reports": {"report_count": 7},
                "submit_queue_pending": 2,
            }))
            fields = ss.h1_fields_from_health(hp)
            self.assertEqual(fields["hackerone_verdict"], "hacker_token_ok")
            self.assertEqual(fields["hackerone_programs_checked"], 2)
            self.assertEqual(fields["hackerone_reports_synced"], 7)

    def test_render_redacts_url_by_default(self):
        st = {"phase": "running", "url": "http://secret.example", "checkpoint_failures": 2,
              "ssh_status": "enabled", "ssh_command": "ssh -p 2222 root@host.example"}
        out = ss.render_summary(st)
        self.assertNotIn("secret.example", out)
        self.assertIn("checkpoint failures", out.lower())
        out2 = ss.render_summary(st, show_url=True)
        self.assertIn("secret.example", out2)
        self.assertIn("root@host.example", out2)


if __name__ == "__main__":
    unittest.main()
