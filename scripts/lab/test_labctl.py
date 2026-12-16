#!/usr/bin/env python3
"""Offline unit tests for labctl.py."""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import labctl  # noqa: E402


class FakeRes:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class LabctlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(
            os.environ,
            {
                "ARTEX_DRIVE_REMOTE": "drive:",
                "ARTEX_LAB_PAT": "tok",
                "ARTEX_LAB_REPO": "o/lab",
                "ARTEX_LAB_STATE_DIR": self.tmp.name,
            },
        )
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_dispatch_payload(self):
        calls = []
        with mock.patch.object(labctl, "github", side_effect=lambda *a, **k: calls.append((a, k)) or {}):
            sid = labctl.dispatch_session("static", 45)
        self.assertRegex(sid, r"^[0-9a-f-]{36}$")
        method, path = calls[0][0][0], calls[0][0][1]
        body = calls[0][0][2]
        self.assertEqual(method, "POST")
        self.assertIn("/repos/o/lab/actions/workflows/lab-session.yml/dispatches", path)
        self.assertEqual(body["ref"], "main")
        self.assertEqual(body["inputs"], {"session_id": sid, "lab": "static", "minutes": "45"})
        meta = Path(self.tmp.name) / f"{sid}.json"
        self.assertTrue(meta.is_file())

    def test_status_parses_json(self):
        with mock.patch.object(labctl, "rclone", return_value=FakeRes(0, '{"state":"ready"}')):
            self.assertEqual(labctl.status("11111111-1111-4111-8111-111111111111")["state"], "ready")

    def test_next_seq(self):
        res = FakeRes(0, "000001.json\n000004.json\nnotes.txt\n")
        with mock.patch.object(labctl, "rclone", return_value=res):
            self.assertEqual(labctl._next_seq("11111111-1111-4111-8111-111111111111"), 5)

    def test_exec_uploads_command_and_waits_for_output(self):
        uploaded = []
        outs = iter(
            [
                FakeRes(0, ""),  # upload cmd copyto
                FakeRes(1, "", "object not found"),  # first poll
                FakeRes(0, json.dumps({"exit": 0, "stdout": "hi", "stderr": ""})),  # result
            ]
        )

        def fake_rclone(*args, check=True, input_text=None):
            if args[0] == "lsf":
                return FakeRes(0, "")
            if args[0] == "copyto":
                uploaded.append((args[1], args[2]))
                return FakeRes(0)
            if args[0] == "cat":
                return next(outs)
            return FakeRes(0)

        with mock.patch.object(labctl, "rclone", side_effect=fake_rclone), mock.patch.object(labctl.time, "sleep"):
            out = labctl.exec_cmd("11111111-1111-4111-8111-111111111111", "id", 5)
        self.assertEqual(out["stdout"], "hi")
        self.assertEqual(out["seq"], 1)
        self.assertTrue(uploaded[0][1].endswith("/cmd/000001.json"))

    def test_download_decodes_base64(self):
        payload = {"exit": 0, "stdout": base64.b64encode(b"hello").decode()}
        with mock.patch.object(labctl, "exec_cmd", return_value=payload):
            dest = Path(self.tmp.name) / "out.bin"
            labctl.download_file("11111111-1111-4111-8111-111111111111", "a.bin", str(dest))
            self.assertEqual(dest.read_bytes(), b"hello")

    def test_upload_rejects_path_names(self):
        with mock.patch.object(labctl, "rclone", return_value=FakeRes(0)):
            f = Path(self.tmp.name) / "x.bin"
            f.write_bytes(b"1")
            with self.assertRaises(labctl.LabError):
                labctl.upload("11111111-1111-4111-8111-111111111111", str(f), "../evil")
            info = labctl.upload("11111111-1111-4111-8111-111111111111", str(f), "ok.bin")
            self.assertEqual(info["name"], "ok.bin")

    def test_stop_and_checkpoint_write_markers(self):
        uploaded = []

        def fake_rclone(*args, check=True, input_text=None):
            if args[0] == "copyto":
                uploaded.append(args[2])
            return FakeRes(0)

        with mock.patch.object(labctl, "rclone", side_effect=fake_rclone):
            labctl.stop("11111111-1111-4111-8111-111111111111")
            labctl.checkpoint("11111111-1111-4111-8111-111111111111")
        self.assertTrue(uploaded[0].endswith("/stop"))
        self.assertIn("/checkpoint/", uploaded[1])


if __name__ == "__main__":
    unittest.main()
