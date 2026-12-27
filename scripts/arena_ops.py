#!/usr/bin/env python3
"""Arena Ops Bridge executor (host-side, driven by the session watch loop).

Reads an ops file queued in Drive control/arena-ops.json:

  {"id": "20261227T120000Z-1", "run_id": "123456789", "ops": [
      {"type": "api",   "method": "GET", "path": "/api/agents", "timeout": 30},
      {"type": "shell", "command": "id; ls /app/data | head", "timeout": 120}
  ]}

`id` must be a fresh unique value per batch. `run_id` should be the target
GitHub run id from Drive control/status.json; a batch addressed to another
run is consumed without executing. An optional `expires_at` ISO timestamp
also makes the batch fail closed once past.

Executes each op — ARTEX REST API calls (admin login via
ARTEX_ADMIN_PASSWORD) or shell commands inside the artex container
(docker compose exec) — writes results to --result, and records the
processed batch id in --seen-file so each batch runs exactly once.
Best-effort by contract: every failure becomes a result entry and the
script exits 0 on all handled paths so the watch loop is never broken.
The operator (Arena) only ever writes the ops file in the private Drive
control folder; results are read back from control/arena-ops-result.json.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OUTPUT_CAP = 8000
MAX_OPS_TIMEOUT = 600.0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clip(s) -> str:
    s = str(s or "")
    return s if len(s) <= OUTPUT_CAP else s[:OUTPUT_CAP] + "…[truncated]"


def _is_expired(doc: dict) -> bool:
    raw = doc.get("expires_at")
    if not raw:
        return False
    try:
        when = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return True  # fail closed on an unparseable expiry
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when <= datetime.now(timezone.utc)


class Executor:
    def __init__(self, base_url: str, compose_file: str, work_dir: str, budget: float):
        self.base = base_url.rstrip("/")
        self.compose_file = compose_file
        self.work_dir = work_dir
        self.deadline = time.monotonic() + budget
        self.token = None

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def _timeout(self, op, default: float) -> float:
        try:
            want = float(op.get("timeout") or default)
        except (TypeError, ValueError):
            want = default
        return max(1.0, min(want, MAX_OPS_TIMEOUT, self.remaining() or 1.0))

    def login(self) -> None:
        password = os.environ.get("ARTEX_ADMIN_PASSWORD", "")
        if not password:
            raise RuntimeError("ARTEX_ADMIN_PASSWORD not set")
        data = json.dumps({"username": "ARTEX", "password": password}).encode()
        req = urllib.request.Request(
            self.base + "/api/auth/login", data=data,
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (loopback API)
            body = json.loads(resp.read().decode("utf-8", "replace") or "{}")
        self.token = body.get("token") or ""
        if not self.token:
            raise RuntimeError("login response carried no token")

    def api(self, op: dict) -> dict:
        method = str(op.get("method") or "GET").upper()
        path = str(op.get("path") or "")
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise ValueError(f"method not allowed: {method}")
        if not path.startswith("/api/"):
            raise ValueError("path must start with /api/")
        if self.token is None:
            self.login()
        payload = op.get("body") if op.get("body") is not None else op.get("json")
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {"Authorization": f"Bearer {self.token}"}
        if data:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout(op, 30)) as resp:  # noqa: S310
                return {"ok": True, "status": resp.status,
                        "output": _clip(resp.read().decode("utf-8", "replace"))}
        except urllib.error.HTTPError as exc:
            try:
                text = exc.read().decode("utf-8", "replace")
            except Exception:
                text = ""
            return {"ok": 200 <= exc.code < 300, "status": exc.code, "output": _clip(text)}

    def shell(self, op: dict) -> dict:
        command = str(op.get("command") or "")
        if not command.strip():
            raise ValueError("empty shell command")
        if len(command) > 8000:
            raise ValueError("shell command too long")
        prefix_env = os.environ.get("ARENA_OPS_SHELL_PREFIX", "")
        if prefix_env:
            argv = shlex.split(prefix_env) + [command]
        else:
            argv = ["docker", "compose", "-f", self.compose_file, "exec", "-T",
                    "artex", "sh", "-lc", command]
        timeout = self._timeout(op, 120)
        try:
            proc = subprocess.run(argv, cwd=self.work_dir, capture_output=True,
                                  text=True, timeout=timeout)
            out = proc.stdout or ""
            if proc.stderr:
                out += "\n[stderr]\n" + proc.stderr
            return {"ok": proc.returncode == 0, "exit": proc.returncode, "output": _clip(out)}
        except subprocess.TimeoutExpired as exc:
            raw = exc.stdout or ""
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8", "replace")
            return {"ok": False, "exit": None, "output": _clip(raw),
                    "error": f"timeout after {timeout:.0f}s"}

    def run_op(self, i: int, op: dict) -> dict:
        if self.remaining() <= 0:
            return {"i": i, "type": op.get("type"), "ok": False, "skipped": "budget exhausted"}
        try:
            kind = str(op.get("type") or "")
            if kind == "api":
                res = self.api(op)
            elif kind == "shell":
                res = self.shell(op)
            else:
                raise ValueError(f"unknown op type: {kind!r}")
            return {"i": i, "type": kind, **res}
        except Exception as exc:
            return {"i": i, "type": op.get("type"), "ok": False, "error": str(exc)[:500]}


def main() -> int:
    ap = argparse.ArgumentParser(description="Execute one Arena ops batch")
    ap.add_argument("--ops", required=True)
    ap.add_argument("--result", required=True)
    ap.add_argument("--seen-file", required=True)
    ap.add_argument("--base-url", default=os.environ.get("ARTEX_LOCAL_URL", "http://127.0.0.1:8787"))
    ap.add_argument("--compose-file", default="docker-compose.deploy.yml")
    ap.add_argument("--work-dir", default=".")
    ap.add_argument("--budget-seconds", type=float, default=300)
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    args = ap.parse_args()

    try:
        doc = json.loads(Path(args.ops).read_text())
    except Exception as exc:
        print(f"arena_ops: cannot read ops file: {exc}", file=sys.stderr)
        return 0
    if not isinstance(doc, dict):
        print("arena_ops: ops file is not a JSON object", file=sys.stderr)
        return 0
    ops_id = str(doc.get("id", ""))
    ops = doc.get("ops") if isinstance(doc.get("ops"), list) else []
    try:
        seen = Path(args.seen_file).read_text().strip()
    except Exception:
        seen = ""
    if not ops_id or ops_id == seen:
        return 0
    doc_run_id = str(doc.get("run_id", "") or "")
    if doc_run_id and doc_run_id != str(args.run_id or ""):
        Path(args.seen_file).write_text(ops_id + "\n")
        print(f"arena_ops: batch {ops_id} is for run {doc_run_id}, not this run; skipped")
        return 0
    if _is_expired(doc):
        Path(args.seen_file).write_text(ops_id + "\n")
        print(f"arena_ops: batch {ops_id} is expired; skipped")
        return 0

    executor = Executor(args.base_url, args.compose_file, args.work_dir, args.budget_seconds)
    results = [executor.run_op(i, op if isinstance(op, dict) else {})
               for i, op in enumerate(ops)]
    Path(args.result).write_text(
        json.dumps({"id": doc.get("id"), "executed_at": _now(), "results": results}, indent=2) + "\n")
    Path(args.seen_file).write_text(ops_id + "\n")
    print(f"arena_ops: executed batch {ops_id}: {len(results)} op(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
