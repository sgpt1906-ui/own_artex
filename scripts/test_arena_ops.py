import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import arena_ops


class FakeResponse:
    def __init__(self, body=b""):
        self._body = body
        self.status = 200

    def read(self, *args, **kwargs):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class ArenaOpsMainTest(unittest.TestCase):
    def run_main(self, tmp, doc, run_id="42"):
        ops = Path(tmp) / "ops.json"
        result = Path(tmp) / "result.json"
        seen = Path(tmp) / "seen.txt"
        if doc is not None:
            ops.write_text(doc if isinstance(doc, str) else json.dumps(doc))
        argv = [
            "arena_ops.py", "--ops", str(ops), "--result", str(result),
            "--seen-file", str(seen), "--work-dir", tmp,
            "--budget-seconds", "30", "--run-id", run_id,
        ]
        with mock.patch.object(sys, "argv", argv):
            rc = arena_ops.main()
        self.assertEqual(rc, 0)
        return result, seen

    def test_shell_runs_once_and_marks_seen(self):
        marker_code = "open('marker.txt','a').write('x\\n'); print('hello-bridge')"
        doc = {"id": "batch-1", "run_id": "42",
               "ops": [{"type": "shell", "command": marker_code}]}
        with tempfile.TemporaryDirectory() as tmp:
            env = {"ARENA_OPS_SHELL_PREFIX": f"{sys.executable} -c"}
            with mock.patch.dict(os.environ, env):
                result, seen = self.run_main(tmp, doc)
                payload = json.loads(result.read_text())
                self.assertEqual(payload["id"], "batch-1")
                self.assertTrue(payload["results"][0]["ok"])
                self.assertIn("hello-bridge", payload["results"][0]["output"])
                self.assertEqual(seen.read_text().strip(), "batch-1")
                self.assertEqual(Path(tmp, "marker.txt").read_text(), "x\n")

                result.unlink()
                result2, _ = self.run_main(tmp, doc)
                self.assertFalse(result2.exists(), "seen batch must not execute again")
                self.assertEqual(Path(tmp, "marker.txt").read_text(), "x\n")

    def test_wrong_run_id_is_consumed_without_executing(self):
        doc = {"id": "batch-2", "run_id": "999",
               "ops": [{"type": "shell", "command": "print('nope')"}]}
        with tempfile.TemporaryDirectory() as tmp:
            env = {"ARENA_OPS_SHELL_PREFIX": f"{sys.executable} -c"}
            with mock.patch.dict(os.environ, env):
                result, seen = self.run_main(tmp, doc, run_id="42")
            self.assertFalse(result.exists())
            self.assertEqual(seen.read_text().strip(), "batch-2")

    def test_expired_batch_is_consumed_without_executing(self):
        doc = {"id": "batch-3", "run_id": "42", "expires_at": "2000-01-01T00:00:00Z",
               "ops": [{"type": "shell", "command": "print('nope')"}]}
        with tempfile.TemporaryDirectory() as tmp:
            result, seen = self.run_main(tmp, doc)
            self.assertFalse(result.exists())
            self.assertEqual(seen.read_text().strip(), "batch-3")

    def test_invalid_ops_file_is_best_effort(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, seen = self.run_main(tmp, "not json")
            self.assertFalse(result.exists())
            self.assertFalse(seen.exists())


class ArenaOpsExecutorTest(unittest.TestCase):
    def executor(self):
        ex = arena_ops.Executor("http://127.0.0.1:8787", "docker-compose.deploy.yml", ".", 60)
        ex.token = "test-token"
        return ex

    def test_api_rejects_non_api_path(self):
        result = self.executor().run_op(0, {"type": "api", "method": "GET", "path": "/etc/passwd"})
        self.assertFalse(result["ok"])
        self.assertIn("/api/", result["error"])

    def test_api_post_sends_auth_and_body(self):
        captured = {}

        def fake_urlopen(req, timeout=30):
            captured["url"] = req.full_url
            captured["method"] = req.get_method()
            captured["auth"] = req.headers.get("Authorization")
            captured["data"] = req.data
            return FakeResponse(b'{"ok":true}')

        with mock.patch.object(arena_ops.urllib.request, "urlopen", fake_urlopen):
            result = self.executor().run_op(0, {
                "type": "api", "method": "POST", "path": "/api/example",
                "body": {"a": 1},
            })
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["output"], '{"ok":true}')
        self.assertEqual(captured["url"], "http://127.0.0.1:8787/api/example")
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["auth"], "Bearer test-token")
        self.assertEqual(json.loads(captured["data"]), {"a": 1})

    def test_api_http_error_is_reported_not_raised(self):
        def fake_urlopen(req, timeout=30):
            raise urllib.error.HTTPError(
                req.full_url, 403, "Forbidden", hdrs=None, fp=io.BytesIO(b"denied"))

        with mock.patch.object(arena_ops.urllib.request, "urlopen", fake_urlopen):
            result = self.executor().run_op(0, {"type": "api", "method": "GET", "path": "/api/no"})
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], 403)
        self.assertEqual(result["output"], "denied")

    def test_unknown_op_type(self):
        result = self.executor().run_op(3, {"type": "teleport"})
        self.assertEqual(result["i"], 3)
        self.assertFalse(result["ok"])
        self.assertIn("unknown op type", result["error"])

    def test_expired_helper(self):
        self.assertTrue(arena_ops._is_expired({"expires_at": "2000-01-01T00:00:00Z"}))
        self.assertTrue(arena_ops._is_expired({"expires_at": "not-a-date"}))
        self.assertFalse(arena_ops._is_expired({"expires_at": "2999-01-01T00:00:00Z"}))
        self.assertFalse(arena_ops._is_expired({}))


if __name__ == "__main__":
    unittest.main()
