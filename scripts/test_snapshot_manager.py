import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import snapshot_manager as sm


class TreeFingerprintTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.old_root = sm.ROOT
        sm.ROOT = self.root
        (self.root / "data" / "tasks").mkdir(parents=True)
        (self.root / "data" / "hermes" / "logs").mkdir(parents=True)
        (self.root / "keys").mkdir()
        (self.root / "skills").mkdir()

    def tearDown(self):
        sm.ROOT = self.old_root
        self.tmp.cleanup()

    def _write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def test_stable_when_unchanged(self):
        self._write("data/tasks/a.txt", "hello")
        h1, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        h2, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        self.assertEqual(h1, h2)

    def test_excluded_log_change_ignored(self):
        self._write("data/tasks/a.txt", "hello")
        self._write("data/hermes/logs/x.log", "one")
        h1, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        self._write("data/hermes/logs/x.log", "one-two-three")
        h2, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        self.assertEqual(h1, h2)

    def test_real_change_detected(self):
        p = self._write("data/tasks/a.txt", "hello")
        h1, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        p.write_text("hello!")
        os.utime(p, ns=(p.stat().st_atime_ns, p.stat().st_mtime_ns + 1000))
        h2, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        self.assertNotEqual(h1, h2)


class DescriptorTest(unittest.TestCase):
    FULL = {"snapshot_id": "20261222T113111Z-1", "filename": "artex-state-20261222T113111Z-1.tar.gz.age",
            "sha256": "a" * 64, "size": 10, "scope": "full",
            "parts": [{"name": "p0", "size": 10, "sha256": "b" * 64}],
            "fingerprints": {"quick": "q", "tree": "t", "full": "f"}}

    def test_quick_base_from_full(self):
        d = sm._quick_base_descriptor(self.FULL)
        self.assertEqual(d["filename"], self.FULL["filename"])
        self.assertEqual(d["scope"], "full")

    def test_quick_base_from_quick(self):
        quick = {"snapshot_id": "20261222T120000Z-1", "filename": "artex-state-q.tar.gz.age",
                 "scope": "quick", "base": self.FULL}
        d = sm._quick_base_descriptor(quick)
        self.assertEqual(d["filename"], self.FULL["filename"])

    def test_quick_base_none(self):
        self.assertIsNone(sm._quick_base_descriptor(None))
        self.assertIsNone(sm._quick_base_descriptor({"scope": "quick"}))

    def test_protected_includes_base(self):
        quick = {"filename": "artex-state-q.tar.gz.age", "base": self.FULL}
        names = sm._protected_filenames(quick, self.FULL)
        self.assertIn("artex-state-q.tar.gz.age", names)
        self.assertIn(self.FULL["filename"], names)

    def test_group_base_sidecar(self):
        base = sm._snapshot_group_base(self.FULL["filename"] + ".json")
        self.assertEqual(base, self.FULL["filename"])
        self.assertIsNone(sm._snapshot_group_base("pending-parts.json"))

    def test_descriptor_from_listing(self):
        items = [
            {"Name": self.FULL["filename"] + ".part-0001", "Size": 5, "IsDir": False},
            {"Name": self.FULL["filename"] + ".part-0000", "Size": 10, "IsDir": False},
            {"Name": "unrelated.txt", "Size": 1, "IsDir": False},
        ]
        d = sm._descriptor_from_listing("20261222T113111Z-1", items, "c" * 64)
        self.assertEqual(d["filename"], self.FULL["filename"])
        self.assertEqual([p["name"] for p in d["parts"]],
                         [self.FULL["filename"] + ".part-0000", self.FULL["filename"] + ".part-0001"])
        self.assertEqual(d["size"], 15)
        self.assertEqual(d["sha256"], "c" * 64)


if __name__ == "__main__":
    unittest.main()
