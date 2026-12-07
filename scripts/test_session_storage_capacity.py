"""Session-repair-only tests; no provider requests, containers or ARTEX startup."""
import importlib.util
import json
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


if __name__ == "__main__":
    unittest.main()
