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

    def test_excluded_suffix_change_ignored(self):
        self._write("data/tasks/a.txt", "hello")
        self._write("data/traffic/_index/index.sqlite", "live")
        self._write("data/traffic/_index/index.sqlite.corrupt", "junk-one")
        h1, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        self._write("data/traffic/_index/index.sqlite.corrupt", "junk-two-two-two")
        h2, _, _ = sm.tree_fingerprint(("data", "keys", "skills"))
        self.assertEqual(h1, h2)
        self.assertTrue(sm._is_excluded_rel("data/traffic/_index/index.sqlite.fixed"))
        self.assertFalse(sm._is_excluded_rel("data/traffic/_index/index.sqlite"))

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


class SafeTarTest(unittest.TestCase):
    def _write_tar(self, members):
        import tarfile

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "test.tar"
        with tarfile.open(path, "w") as tf:
            for name, link in members:
                ti = tarfile.TarInfo(name)
                if link is not None:
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = link
                else:
                    ti.size = 0
                tf.addfile(ti)
        return path

    def test_allows_system_venv_absolute_symlink(self):
        # Regression: an agent venv under data/tasks links to the system
        # python; restore used to reject it and brick the snapshot.
        p = self._write_tar([
            ("data/tasks/29/i8583/.venv/bin/python3", "/usr/local/bin/python3"),
            ("data/tasks/29/i8583/.venv/bin/python", "/usr/local/bin/python3"),
        ])
        sm.verify_safe_tar(p)  # must not raise

    def test_allows_existing_runtime_prefixes(self):
        p = self._write_tar([
            ("data/hermes/x", "/opt/hermes/tool/bin/x"),
            ("data/tasks/fixture", "/app/data/other"),
        ])
        sm.verify_safe_tar(p)

    def test_rejects_absolute_symlink_to_sensitive_path(self):
        p = self._write_tar([("data/evil", "/etc/shadow")])
        with self.assertRaises(RuntimeError):
            sm.verify_safe_tar(p)

    def test_rejects_member_through_symlink(self):
        p = self._write_tar([
            ("data/evil", "/usr/local/bin"),
            ("data/evil/pwned", None),
        ])
        with self.assertRaises(RuntimeError):
            sm.verify_safe_tar(p)

    def test_allows_tmp_chromium_singleton_symlink(self):
        # Regression (run 51953028168): Chromium profile lock inside a task
        # workspace points at a per-run /tmp socket dir.
        p = self._write_tar([
            ("data/tasks/27/i10096/prof3/SingletonSocket",
             "/tmp/org.chromium.Chromium.NZ2T95/SingletonSocket"),
        ])
        sm.verify_safe_tar(p)  # must not raise

    def test_allows_tool_and_devnull_symlinks(self):
        p = self._write_tar([
            ("data/tasks/x/tool", "/opt/bbot/bin/bbot"),
            ("data/tasks/x/null", "/dev/null"),
        ])
        sm.verify_safe_tar(p)

    def test_rejects_proc_and_dev_targets(self):
        for target in ("/proc/self/environ", "/dev/sda", "/run/secrets/x"):
            p = self._write_tar([("data/evil", target)])
            with self.assertRaises(RuntimeError, msg=target):
                sm.verify_safe_tar(p)

    def test_rejects_parent_traversal_symlink(self):
        p = self._write_tar([("data/evil", "../../etc/passwd")])
        with self.assertRaises(RuntimeError):
            sm.verify_safe_tar(p)



class MultipartUploadTest(unittest.TestCase):
    # The DB snapshot grew to >20 GiB and sequential 1 GiB part uploads
    # kept missing the save deadline; parts are now 256 MiB uploaded by
    # a small pool. This pins the parts bookkeeping under parallelism.

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / "work").mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_parallel_parts_match_expected_and_upload_all(self):
        import hashlib
        import subprocess
        from unittest import mock

        data = bytes(range(256)) * 10 + b"tail"
        enc = self.dir / "enc.bin"
        enc.write_bytes(data)
        uploaded = []

        def fake_run(cmd, **kw):
            return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

        def fake_upload(cfg, local_part, remote_part):
            uploaded.append((remote_part, Path(local_part).stat().st_size))

        with mock.patch.object(sm, "run", fake_run), \
             mock.patch.object(sm, "upload_part_with_retries", fake_upload):
            sha, total, parts = sm.upload_snapshot_multipart(
                self.dir / "rclone.conf", enc, "drive:snaps", "enc.bin",
                self.dir / "work", part_bytes=1024, resume=True, workers=2)

        self.assertEqual(total, len(data))
        self.assertEqual(sha, hashlib.sha256(data).hexdigest())
        self.assertEqual(parts, sm.expected_parts(enc, "enc.bin", 1024))
        self.assertEqual([p["size"] for p in parts], [1024, 1024, len(data) - 2048])
        self.assertEqual(
            sorted(uploaded),
            sorted((f"drive:snaps/enc.bin.part-{i:04d}", p["size"])
                   for i, p in enumerate(parts)))
        self.assertEqual(list((self.dir / "work").glob("upload-part-*.bin")), [])

if __name__ == "__main__":
    unittest.main()


class QuickExcludedTablesTest(unittest.TestCase):
    def _args(self, scope="quick", kind="periodic"):
        return type("A", (), {"scope": scope, "kind": kind})()

    def _full_doc(self):
        return {"filename": "artex-state-x.tar.gz.age", "scope": "full",
                "sha256": "0" * 64, "size": 123, "parts": []}

    def test_pg_dump_command_excludes_when_requested(self):
        cmd = sm._pg_dump_command("dc.yml", "u", "db", ("llm_records",))
        self.assertIn("--exclude-table=llm_records", cmd)
        self.assertEqual(cmd[-1], "db")

    def test_pg_dump_command_no_exclude_by_default(self):
        cmd = sm._pg_dump_command("dc.yml", "u", "db")
        self.assertFalse(any(a.startswith("--exclude-table") for a in cmd))

    def test_quick_excludes_llm_records_with_base(self):
        self.assertEqual(sm._quick_excluded_tables(self._args(), self._full_doc()),
                         ("llm_records",))

    def test_quick_without_base_dumps_everything(self):
        self.assertEqual(sm._quick_excluded_tables(self._args(), None), ())

    def test_full_and_final_never_exclude(self):
        self.assertEqual(sm._quick_excluded_tables(self._args(scope="full"), self._full_doc()), ())
        self.assertEqual(sm._quick_excluded_tables(self._args(kind="final"), self._full_doc()), ())
