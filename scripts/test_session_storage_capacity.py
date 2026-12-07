"""Session-repair-only tests; no provider requests, containers or ARTEX startup."""
import importlib.util
import json
import io
import tarfile
import tempfile
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("snapshot_manager", Path(__file__).with_name("snapshot_manager.py"))
snapshots = importlib.util.module_from_spec(spec)
spec.loader.exec_module(snapshots)


def response(data=None, code=0):
    return subprocess.CompletedProcess([], code, stdout=json.dumps(data), stderr="")


class StorageCapacityTests(unittest.TestCase):
    def test_observed_capacity_refuses_full_size_checkpoint(self):
        with patch.object(snapshots.subprocess, "run", return_value=response({"free": 281152385})):
            with self.assertRaisesRegex(RuntimeError, "Insufficient Drive capacity"):
                snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state", 322497003)

    def test_sufficient_capacity_allows_estimated_two_snapshot_reserve(self):
        with patch.object(snapshots.subprocess, "run", return_value=response({"free": 2_000_000_000})):
            value = snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state", 322497003)
        self.assertEqual(value["required_bytes"], 2 * 322497003 + 64 * 1024 * 1024)
        self.assertFalse(value["additional_analysis_capacity_reserved"])

    def test_single_save_can_use_capacity_reserved_at_startup(self):
        with patch.object(snapshots.subprocess, "run", return_value=response({"free": 390_000_000})):
            value = snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state", 322497003, reserve_snapshots=1)
        self.assertEqual(value["reserve_snapshots"], 1)

    def test_unknown_capacity_is_not_success(self):
        for free in (None, -1, True, "1000000000"):
            with self.subTest(free=free), patch.object(snapshots.subprocess, "run", return_value=response({"free": free})):
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state", 322497003)

    def test_reads_latest_size_before_startup(self):
        with patch.object(snapshots.subprocess, "run", side_effect=[response({"free": 2_000_000_000}), response({"size": 322497003})]) as run:
            value = snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state")
        self.assertEqual(value["main_snapshot_estimate_bytes"], 322497003)
        self.assertIn("--head", run.call_args_list[1].args[0])

    def test_missing_pointer_requires_successful_empty_listing(self):
        with patch.object(snapshots.subprocess, "run", side_effect=[response({"free": 2_000_000_000}), response(code=1), response([])]):
            value = snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state")
        self.assertEqual(value["main_snapshot_estimate_bytes"], 256 * 1024 * 1024)

    def test_unreadable_existing_pointer_is_not_fresh(self):
        with patch.object(snapshots.subprocess, "run", side_effect=[response({"free": 2_000_000_000}), response(code=1), response([{"Name": "latest.json"}])]):
            with self.assertRaisesRegex(RuntimeError, "unreadable"):
                snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state")

    def test_failed_quota_request_refuses_startup(self):
        with patch.object(snapshots.subprocess, "run", return_value=response(code=1)):
            with self.assertRaisesRegex(RuntimeError, "quota check failed"):
                snapshots.check_storage_capacity(Path("unused"), "artex:own_artex_state", 322497003)


class SnapshotRetentionSafetyTests(unittest.TestCase):
    newest = "artex-state-20261207T132940Z-47828122064.tar.age"
    old = "artex-state-20261206T150221Z-47657733973.tar.age"

    def run_retention(self, *, permanent=False, active=None, extra=None):
        files = [{"Name": self.newest}, {"Name": self.old}, *(extra or [])]
        with patch.object(snapshots, "run", return_value=response(files)), patch.object(snapshots.subprocess, "run", return_value=response()) as remove:
            snapshots.prune_snapshots(Path("unused"), "artex:own_artex_state/snapshots", keep=1,
                active_filename=active or self.newest, permanent_delete=permanent)
        return remove.call_args_list

    def test_default_retention_never_requests_permanent_removal(self):
        calls = self.run_retention()
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertNotIn("--drive-use-trash=false", call.args[0])
            self.assertNotIn("cleanup", call.args[0])
            self.assertIn(self.old, call.args[0][-1])

    def test_permanent_retention_requires_opt_in_and_remains_exact_file_scoped(self):
        calls = self.run_retention(permanent=True)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("--drive-use-trash=false", call.args[0])
            self.assertIn("deletefile", call.args[0])
            self.assertNotIn(self.newest, call.args[0][-1])

    def test_active_snapshot_and_noncanonical_names_are_never_deleted(self):
        calls = self.run_retention(permanent=True, active=self.old,
            extra=[{"Name": "artex-state-../../escape.tar.age"}, {"Name": "unrelated-backup.tar.age"}])
        self.assertEqual(calls, [])


class SnapshotArchiveCompatibilityTests(unittest.TestCase):
    def archive(self, root, entries):
        path = Path(root) / "snapshot.tar"
        with tarfile.open(path, "w") as archive:
            for name, kind, value in entries:
                member = tarfile.TarInfo(name)
                member.mode = 0o700
                if kind == "file":
                    raw = value.encode()
                    member.size = len(raw)
                    archive.addfile(member, io.BytesIO(raw))
                else:
                    member.type = {"symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
                                   "directory": tarfile.DIRTYPE, "fifo": tarfile.FIFOTYPE}[kind]
                    member.linkname = value
                    archive.addfile(member)
        return path

    def rejects(self, entries):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(RuntimeError):
                snapshots.verify_safe_tar(self.archive(root, entries))

    def test_npm_relative_binary_link_roundtrip_without_execution(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.archive(root, [("data/tasks/1/node_modules/pkg/cli.js", "file", "not executed"),
                ("data/tasks/1/node_modules/.bin/cli", "symlink", "../pkg/cli.js")])
            snapshots.verify_safe_tar(path)
            destination = Path(root) / "restored"
            destination.mkdir()
            snapshots.extract_verified_bundle(path, destination)
            self.assertEqual((destination / "data/tasks/1/node_modules/.bin/cli").read_text(), "not executed")

    def test_venv_local_lib_link_allowed(self):
        with tempfile.TemporaryDirectory() as root:
            snapshots.verify_safe_tar(self.archive(root, [("data/tasks/1/venv/lib", "directory", ""),
                ("data/tasks/1/venv/lib64", "symlink", "lib")]))

    def test_absolute_member_rejected(self):
        self.rejects([("/tmp/escape", "file", "blocked")])

    def test_traversal_member_rejected(self):
        self.rejects([("data/tasks/1/../../escape", "file", "blocked")])

    def test_absolute_interpreter_link_rejected(self):
        self.rejects([("data/tasks/1/venv/python", "symlink", "/usr/bin/python3")])

    def test_cross_task_link_rejected(self):
        self.rejects([("data/tasks/1/escape", "symlink", "../2/secret")])

    def test_key_directory_link_rejected(self):
        self.rejects([("data/tasks/1/escape", "symlink", "../../../keys/secret.key")])

    def test_child_beneath_link_rejected_regardless_of_order(self):
        entries = [("data/tasks/1/dir", "symlink", "real"), ("data/tasks/1/dir/child", "file", "blocked")]
        self.rejects(entries)
        self.rejects(list(reversed(entries)))

    def test_link_pivot_rejected(self):
        self.rejects([("data/tasks/1/link", "symlink", "next/file"),
                      ("data/tasks/1/next", "symlink", "real")])

    def test_same_task_hardlink_allowed(self):
        with tempfile.TemporaryDirectory() as root:
            snapshots.verify_safe_tar(self.archive(root, [("data/tasks/1/file", "file", "inert"),
                ("data/tasks/1/copy", "hardlink", "data/tasks/1/file")]))

    def test_cross_task_hardlink_rejected(self):
        self.rejects([("data/tasks/2/file", "file", "inert"),
                      ("data/tasks/1/copy", "hardlink", "data/tasks/2/file")])

    def test_duplicate_and_special_members_rejected(self):
        self.rejects([("data/file", "file", "first"), ("data/file", "file", "second")])
        self.rejects([("data/tasks/1/pipe", "fifo", "")])


if __name__ == "__main__":
    unittest.main()
