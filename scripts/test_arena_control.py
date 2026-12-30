import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arena_control as ac


def write_frame(root: Path, session: str, seq: int, frame: dict):
    p = root / "cmd" / session / f"{seq:06d}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(frame) + "\n")


def read_result(root: Path, session: str, seq: int) -> dict:
    return json.loads((root / "res" / session / f"{seq:06d}.json").read_text())


class ManagerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "box"
        self.root.mkdir()
        env = {"ARENA_CONTROL_SHELL_PREFIX": "bash --norc -i"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.box = ac.DriveBox(str(self.root), None, "")
        self.mgr = ac.SessionManager(self.box, "docker-compose.deploy.yml", self.tmp.name, "42")
        self.addCleanup(self.mgr.close_all)

    def frame(self, session, seq, frame):
        frame.setdefault("run_id", "42")
        return self.mgr.handle_frame(session, seq, frame)

    def test_exec_persists_cwd_and_env(self):
        r1 = self.frame("s1", 1, {"type": "exec", "target": "host", "block": True,
                                  "command": "cd /tmp && export ARENA_TEST_MARK=hello42 && pwd"})
        self.assertEqual(r1["state"], "done", r1)
        self.assertTrue(r1["ok"], r1)
        self.assertIn("/tmp", r1["output"])
        r2 = self.frame("s1", 2, {"type": "exec", "target": "host", "block": True,
                                  "command": "pwd; echo mark=$ARENA_TEST_MARK"})
        self.assertEqual(r2["state"], "done", r2)
        self.assertIn("/tmp", r2["output"])
        self.assertIn("mark=hello42", r2["output"])

    def test_exec_exit_code_and_stderr(self):
        r = self.frame("s1", 1, {"type": "exec", "target": "host", "block": True,
                                 "command": "(echo out; echo err >&2; exit 3)"})
        self.assertEqual(r["state"], "done")
        self.assertEqual(r["exit"], 3)
        self.assertFalse(r["ok"])
        self.assertIn("out", r["output"])
        self.assertIn("err", r["output"])

    def test_nonblocking_exec_poll_and_stdin(self):
        r1 = self.frame("s1", 1, {"type": "exec", "target": "host",
                                  "command": "read x; echo got:$x"})
        self.assertEqual(r1["state"], "running", r1)
        self.frame("s1", 2, {"type": "stdin", "target": "host", "text": "hello\n"})
        deadline = time.time() + 5
        snap = None
        while time.time() < deadline:
            snap = self.frame("s1", 3, {"type": "poll", "target": "host", "for_seq": 1})
            if snap["state"] == "done":
                break
            time.sleep(0.05)
        self.assertEqual(snap["state"], "done", snap)
        self.assertIn("got:hello", snap["output"])

    def test_long_running_then_signal(self):
        # Synchronize on the job having actually started before signalling.
        # An INT delivered while the interactive shell is still forking the
        # command hits only the shell (which tolerates SIGINT), the job then
        # runs to completion, and the state check below flakes. The marker is
        # created by the job process itself, after its SIGINT handler is
        # installed, so once it exists the signal is guaranteed to land.
        marker = Path(self.tmp.name) / "sleeping.marker"
        job = ("python3 -c \"import time; open('%s','w').close(); time.sleep(30)\""
               % marker)
        self.frame("s1", 1, {"type": "exec", "target": "host", "command": job})
        deadline = time.time() + 5
        while time.time() < deadline and not marker.exists():
            time.sleep(0.05)
        self.assertTrue(marker.exists(), "signalled job never started")
        r = self.frame("s1", 2, {"type": "signal", "target": "host", "signal": "INT"})
        self.assertTrue(r["ok"], r)
        deadline = time.time() + 5
        snap = None
        while time.time() < deadline:
            snap = self.frame("s1", 3, {"type": "poll", "target": "host", "for_seq": 1})
            if snap["state"] != "running":
                break
            time.sleep(0.05)
        self.assertIsNotNone(snap)
        self.assertNotEqual(snap["state"], "running", snap)

    def test_wrong_run_id_not_executed(self):
        marker = Path(self.tmp.name) / "nope.txt"
        r = self.frame("s1", 1, {"type": "exec", "target": "host", "block": True,
                                 "run_id": "999",
                                 "command": f"touch {marker}"})
        self.assertEqual(r["state"], "error")
        self.assertIn("run_id mismatch", r["error"])
        self.assertFalse(marker.exists())

    def test_expired_frame_not_executed(self):
        marker = Path(self.tmp.name) / "nope2.txt"
        r = self.frame("s1", 1, {"type": "exec", "target": "host", "block": True,
                                 "expires_at": "2000-01-01T00:00:00Z",
                                 "command": f"touch {marker}"})
        self.assertEqual(r["state"], "error")
        self.assertFalse(marker.exists())

    def test_unknown_target_and_type(self):
        r = self.frame("s1", 1, {"type": "exec", "target": "bogus", "command": "id"})
        self.assertEqual(r["state"], "error")
        self.assertIn("unknown target", r["error"])
        r2 = self.frame("s1", 2, {"type": "teleport", "target": "host"})
        self.assertEqual(r2["state"], "error")
        self.assertIn("unknown frame type", r2["error"])

    def test_upload_download_host_target(self):
        src = self.root / "files" / "in" / "hello.txt"
        src.parent.mkdir(parents=True)
        src.write_text("payload-123\n")
        dest = Path(self.tmp.name) / "sub" / "hello.txt"
        r = self.frame("s1", 1, {"type": "upload", "target": "host",
                                 "drive_path": "files/in/hello.txt",
                                 "container_path": str(dest)})
        self.assertEqual(r["state"], "done", r)
        self.assertTrue(r["ok"], r)
        self.assertEqual(dest.read_text(), "payload-123\n")
        r2 = self.frame("s1", 2, {"type": "download", "target": "host",
                                  "container_path": str(dest),
                                  "drive_path": "files/out/hello.txt"})
        self.assertEqual(r2["state"], "done", r2)
        out = self.root / "files" / "out" / "hello.txt"
        self.assertEqual(out.read_text(), "payload-123\n")
        self.assertEqual(r2["size"], len("payload-123\n"))
        self.assertEqual(r2["sha256"], ac._sha256_file(dest))

    def test_api_frame_dispatch(self):
        canned = {"ok": True, "status": 200, "output": "{}"}
        with mock.patch.object(ac.arena_ops.Executor, "run_op", lambda self, i, op: canned):
            r = self.frame("s1", 1, {"type": "api", "method": "GET", "path": "/api/stats"})
        self.assertEqual(r["state"], "done")
        self.assertTrue(r["ok"])
        self.assertEqual(r["api_result"]["status"], 200)

    def test_open_close_session(self):
        r = self.frame("sx", 1, {"type": "open", "target": "host"})
        self.assertEqual(r["state"], "done", r)
        r2 = self.frame("sx", 2, {"type": "close", "target": "host"})
        self.assertEqual(r2["state"], "done", r2)
        self.assertNotIn("sx", self.mgr.sessions)


class DaemonMailboxTest(unittest.TestCase):
    def run_daemon(self, root: Path, state: Path, loops=3):
        argv = ["--local-root", str(root), "--state-file", str(state),
                "--work-dir", str(root.parent), "--run-id", "42",
                "--poll-seconds", "0.05", "--max-loops", str(loops),
                "--compose-file", "docker-compose.deploy.yml"]
        with tempfile.TemporaryDirectory() as _unused:
            pass
        with mock.patch.dict(os.environ, {"ARENA_CONTROL_SHELL_PREFIX": "bash --norc -i"}), \
                mock.patch.object(sys, "argv", ["arena_control.py", *argv]):
            self.assertEqual(ac.main(), 0)

    def test_mailbox_exec_once_and_no_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "box"
            root.mkdir()
            state = Path(tmp) / "state.json"
            write_frame(root, "s1", 1, {"type": "exec", "target": "host", "run_id": "42",
                                       "block": True, "command": "echo mailbox-ok"})
            self.run_daemon(root, state, loops=2)
            res = read_result(root, "s1", 1)
            self.assertEqual(res["state"], "done", res)
            self.assertIn("mailbox-ok", res["output"])
            heartbeat = json.loads((root / "heartbeat.json").read_text())
            self.assertEqual(heartbeat["run_id"], "42")
            self.assertEqual(heartbeat["status"], "running")
            # Re-run with same state: seq 1 must be consumed, not re-executed.
            res_path = root / "res" / "s1" / "000001.json"
            res_path.unlink()
            self.run_daemon(root, state, loops=1)
            self.assertFalse(res_path.exists())

    def test_kill_file_pauses_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "box"
            root.mkdir()
            (root / "kill").write_text("paused\n")
            state = Path(tmp) / "state.json"
            write_frame(root, "s1", 1, {"type": "exec", "target": "host", "run_id": "42",
                                       "block": True, "command": "echo should-not-run"})
            self.run_daemon(root, state, loops=1)
            self.assertFalse((root / "res" / "s1" / "000001.json").exists())
            heartbeat = json.loads((root / "heartbeat.json").read_text())
            self.assertEqual(heartbeat["status"], "paused_by_kill")
            (root / "kill").unlink()
            self.run_daemon(root, state, loops=2)
            res = read_result(root, "s1", 1)
            self.assertEqual(res["state"], "done", res)
            self.assertIn("should-not-run", res["output"])

    def test_invalid_frame_json_writes_error_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "box"
            bad = root / "cmd" / "s1" / "000001.json"
            bad.parent.mkdir(parents=True)
            bad.write_text("not json")
            self.run_daemon(root, Path(tmp) / "state.json", loops=1)
            res = read_result(root, "s1", 1)
            self.assertEqual(res["state"], "error")
            self.assertIn("unreadable frame", res["error"])


if __name__ == "__main__":
    unittest.main()
