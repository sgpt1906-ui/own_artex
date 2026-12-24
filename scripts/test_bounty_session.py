"""Unit tests for scripts/bounty-session.py pure helpers (no network, no ARTEX)."""
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "bounty_session", Path(__file__).resolve().parent / "bounty-session.py")
bs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bs)


class ParseHandlesTest(unittest.TestCase):
    def test_env_and_file_merge_dedupe_and_lowercase(self):
        handles, bad = bs.parse_handles("Security, acme", "acme\nbeta # comment\n")
        self.assertEqual(handles, ["security", "acme", "beta"])
        self.assertEqual(bad, [])

    def test_invalid_handles_dropped(self):
        handles, bad = bs.parse_handles("good-one,../evil,has space/x", "")
        # "has" is itself a syntactically valid handle; "../evil" and "space/x" are not.
        self.assertEqual(handles, ["good-one", "has"])
        self.assertEqual(len(bad), 2)

    def test_empty_everywhere(self):
        handles, bad = bs.parse_handles("", "")
        self.assertEqual((handles, bad), ([], []))

    def test_cap_at_max_handles(self):
        raw = ",".join(f"prog{i}" for i in range(25))
        handles, _ = bs.parse_handles(raw, "")
        self.assertEqual(len(handles), bs.MAX_HANDLES)


class ClassifyDiagnoseTest(unittest.TestCase):
    def test_hacker_ok(self):
        diag = {"credentials_configured": True, "checks": {"hacker_me": {"ok": True}}}
        self.assertEqual(bs.classify_diagnose(diag), "hacker_token_ok")

    def test_customer_only(self):
        diag = {"credentials_configured": True,
                "checks": {"hacker_me": {"ok": False}, "customer_me": {"ok": True}}}
        self.assertEqual(bs.classify_diagnose(diag), "customer_token_only")

    def test_no_credentials(self):
        self.assertEqual(bs.classify_diagnose({"credentials_configured": False}),
                         "no_credentials")

    def test_unreachable(self):
        diag = {"credentials_configured": True,
                "checks": {"hacker_me": {"ok": False}, "customer_me": {"ok": False}}}
        self.assertEqual(bs.classify_diagnose(diag), "unreachable_or_unauthorized")

    def test_garbage(self):
        self.assertEqual(bs.classify_diagnose(None), "diagnose_failed")
        self.assertEqual(bs.classify_diagnose({"error": "boom"}), "diagnose_failed")


class TaskDedupeTest(unittest.TestCase):
    def test_marker_found_by_name_or_description(self):
        marker = "H1-Backlog-20261224"
        self.assertTrue(bs.task_list_contains([{"name": f"X {marker}"}], marker))
        self.assertTrue(bs.task_list_contains([{"description": f"old {marker}"}], marker))
        self.assertFalse(bs.task_list_contains([{"name": "unrelated"}], marker))
        self.assertFalse(bs.task_list_contains(None, marker))


if __name__ == "__main__":
    unittest.main()
