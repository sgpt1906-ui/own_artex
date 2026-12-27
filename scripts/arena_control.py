#!/usr/bin/env python3
"""Arena Container Control daemon (host-side, v2 of the Arena Ops Bridge).

Gives the external Arena operator a persistent, whole-environment control
channel during a live ARTEX session. A daemon process runs on the GitHub
runner (started/supervised by the session watch loop in run-artex.yml) and
exchanges sequenced JSON frames with Arena through Drive files under
control/arena/v2/:

  cmd/<session>/<seq>.json   Arena writes (exec/stdin/signal/poll/close/
                             open/upload/download/api frames)
  res/<session>/<seq>.json   daemon writes (running/done/error + output)
  files/in/<name>            Arena -> container uploads (via Drive)
  files/out/<name>           container -> Arena downloads (via Drive)
  heartbeat.json             daemon liveness (run id, sessions, status)
  kill                       if present, the daemon pauses (executes nothing)

Each session is a long-lived shell (docker compose exec ... sh, or a local
sh for the ephemeral runner "host" target) with stdin/stdout pipes, so cwd,
env and shell state persist across frames, output streams back in chunks,
stdin frames can drive interactive programs, and long-running commands keep
running between polls. Targets: every docker-compose.deploy.yml service
(artex, postgres, artex-runner, artex-worker, artex-egress-proxy, tailscale)
plus "host" (the runner VM itself) — all root, all session-scoped.

Frames may carry run_id (must match this daemon's run) and expires_at
(fail-closed once past). The simple one-shot v1 executor (arena_ops.py)
remains as a fallback; this daemon is the emergency/configuration path.
Protocol + emergency playbook: docs/ARENA_CONTROL.md.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import arena_ops  # noqa: E402  (protocol helpers + API executor reuse)

TARGETS = {"host", "artex", "postgres", "artex-runner", "artex-worker",
           "artex-egress-proxy", "tailscale"}
SENTINEL_RE = re.compile(r"\n?__ARENA_DONE_([A-Za-z0-9]+)__:(-?\d+)\n")
PROMPT_RE = re.compile(r"\n?__ARENA_PROMPT_[A-Za-z0-9]+__\n?")
OUTPUT_KEEP = 1_000_000
OUTPUT_RESULT_CAP = 256_000
MAX_FRAME_TIMEOUT = 3600.0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cleanse(text: str) -> str:
    return PROMPT_RE.sub("", SENTINEL_RE.sub("", text))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# Drive mailbox (rclone in production, a local directory for tests/dev)
# --------------------------------------------------------------------------
class DriveBox:
    def __init__(self, local_root: str | None, remote_base: str | None, rclone_config: str):
        self.local_root = Path(local_root) if local_root else None
        self.remote_base = (remote_base or "").rstrip("/") or None
        self.rclone_config = rclone_config

    def _rclone(self, *args, timeout=120):
        return subprocess.run(["rclone", "--config", self.rclone_config, *args],
                              capture_output=True, text=True, timeout=timeout)

    def list_files(self, prefix: str) -> list[str]:
        """All file paths under prefix (relative to the mailbox base)."""
        if self.local_root is not None:
            root = self.local_root / prefix
            if not root.is_dir():
                return []
            return sorted(str(p.relative_to(self.local_root))
                          for p in root.rglob("*") if p.is_file())
        res = self._rclone("lsf", "--recursive", f"{self.remote_base}/{prefix}", timeout=60)
        if res.returncode != 0:
            return []
        out = []
        for line in (res.stdout or "").splitlines():
            line = line.strip()
            if line and not line.endswith("/"):
                out.append(f"{prefix}/{line}")
        return sorted(out)

    def exists(self, rel: str) -> bool:
        if self.local_root is not None:
            return (self.local_root / rel).exists()
        parent = str(Path(rel).parent)
        target = Path(rel).name
        res = self._rclone("lsf", f"{self.remote_base}/{parent}", timeout=60)
        return res.returncode == 0 and target in (res.stdout or "").splitlines()

    def download(self, rel: str, dest: Path, timeout=600) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if self.local_root is not None:
            shutil.copyfile(self.local_root / rel, dest)
            return
        res = self._rclone("copyto", f"{self.remote_base}/{rel}", str(dest), timeout=timeout)
        if res.returncode != 0:
            raise RuntimeError(f"rclone download failed for {rel}: {(res.stderr or '')[-300:]}")

    def upload(self, local: Path, rel: str, timeout=600) -> None:
        if self.local_root is not None:
            dest = self.local_root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(local, dest)
            return
        parent = f"{self.remote_base}/{Path(rel).parent}"
        self._rclone("mkdir", parent, timeout=60)
        res = self._rclone("copyto", str(local), f"{self.remote_base}/{rel}", timeout=timeout)
        if res.returncode != 0:
            raise RuntimeError(f"rclone upload failed for {rel}: {(res.stderr or '')[-300:]}")

    def upload_text(self, rel: str, text: str) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write(text)
            tmp = Path(fh.name)
        try:
            self.upload(tmp, rel, timeout=120)
        finally:
            tmp.unlink(missing_ok=True)


# --------------------------------------------------------------------------
# Persistent shell sessions
# --------------------------------------------------------------------------
NO_BASH_TARGETS = {"postgres", "tailscale"}


def wants_prompt(target: str) -> bool:
    """Prompt mode (interactive bash + PROMPT_COMMAND sentinel) lets stdin
    frames reach foreground programs instead of being eaten as the next
    queued command. Alpine-based targets have no bash; they use line mode."""
    if os.environ.get("ARENA_CONTROL_SHELL_PREFIX"):
        return True
    return target not in NO_BASH_TARGETS


def build_shell_argv(target: str, compose_file: str, prompt_mode: bool = True) -> list[str]:
    prefix = os.environ.get("ARENA_CONTROL_SHELL_PREFIX", "")
    if prefix:  # test/dev override: replaces the whole shell argv
        return shlex.split(prefix)
    if prompt_mode:
        if target == "host":
            return ["bash", "--norc", "-i"]
        return ["docker", "compose", "-f", compose_file, "exec", "-T", target,
                "bash", "--norc", "-i"]
    if target == "host":
        return ["sh"]
    return ["docker", "compose", "-f", compose_file, "exec", "-T", target, "sh"]


class Session:
    def __init__(self, name: str, target: str, compose_file: str, work_dir: str):
        self.name = name
        self.target = target
        self.compose_file = compose_file
        self.work_dir = work_dir
        self.buf = ""
        self.base = 0  # absolute offset of buf[0] (head dropped when trimming)
        self.lock = threading.Lock()
        self.exited = False
        self.exit_code = None
        self.pending: dict[int, dict] = {}
        self.records: dict[int, dict] = {}
        self.reported_offset = 0
        self.token = uuid.uuid4().hex[:12]
        self.prompt_mode = wants_prompt(target)
        self.scan_abs = 0
        self._spawn(self.prompt_mode)
        if self.prompt_mode:
            try:
                self._setup_prompt()
            except Exception:
                # No usable interactive bash (or it never prompted): fall
                # back to plain-sh line mode with per-exec sentinel lines.
                self._kill_proc()
                with self.lock:
                    self.buf, self.base, self.exited = "", 0, False
                self.prompt_mode = False
                self._spawn(False)

    def _spawn(self, prompt_mode: bool):
        argv = build_shell_argv(self.target, self.compose_file, prompt_mode)
        self.proc = subprocess.Popen(
            argv, cwd=self.work_dir, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, start_new_session=True)
        self.reader = threading.Thread(target=self._read_loop, args=(self.proc,), daemon=True)
        self.reader.start()

    def _kill_proc(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=3)
        except Exception:
            pass

    def _setup_prompt(self):
        t = self.token
        self.write(f"export PS1=$'\\n__ARENA_PROMPT_{t}__\\n'\n")
        self.write("PROMPT_COMMAND='printf \"__ARENA_DONE_" + t + "__:%s\\n\" \"$?\"'\n")
        deadline = time.monotonic() + 5
        last_total = -1
        quiet_since = time.monotonic()
        while time.monotonic() < deadline:
            seen = bool(SENTINEL_RE.search(self._slice(0)))
            total = self._total()
            if seen and total == last_total and time.monotonic() - quiet_since > 0.15:
                break
            if total != last_total:
                last_total = total
                quiet_since = time.monotonic()
            time.sleep(0.02)
        else:
            raise RuntimeError("interactive bash prompt never appeared")
        with self.lock:
            self.scan_abs = self._total()

    # -- low level ---------------------------------------------------------
    def _read_loop(self, proc):
        try:
            fd = proc.stdout.fileno()
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                with self.lock:
                    self.buf += chunk.decode("utf-8", "replace")
                    if len(self.buf) > OUTPUT_KEEP:
                        drop = len(self.buf) - OUTPUT_KEEP // 2
                        self.buf = self.buf[drop:]
                        self.base += drop
        except (OSError, ValueError):
            pass
        finally:
            if self.proc is proc:  # ignore a superseded (fallback) process
                with self.lock:
                    self.exited = True
                try:
                    self.exit_code = proc.wait(timeout=5)
                except Exception:
                    self.exit_code = proc.poll()

    def _total(self) -> int:
        return self.base + len(self.buf)

    def _slice(self, start_abs: int, end_abs: int | None = None) -> str:
        with self.lock:
            s = max(0, start_abs - self.base)
            e = len(self.buf) if end_abs is None else max(s, end_abs - self.base)
            return self.buf[s:e]

    def write(self, text: str) -> None:
        if self.exited or self.proc.stdin is None:
            raise RuntimeError("session shell has exited")
        self.proc.stdin.write(text)
        self.proc.stdin.flush()

    def close(self):
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
        except Exception:
            try:
                self.proc.terminate()
            except Exception:
                pass
        try:
            self.proc.wait(timeout=3)
        except Exception:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except Exception:
                pass
        for stream in (getattr(self.proc, "stdin", None), getattr(self.proc, "stdout", None)):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass

    def send_signal(self, sig: int) -> None:
        os.killpg(self.proc.pid, sig)

    # -- exec tracking -----------------------------------------------------
    def start_exec(self, seq: int, command: str, timeout: float) -> dict:
        if self.prompt_mode:
            token = self.token
        else:
            token = uuid.uuid4().hex[:12]
        with self.lock:
            start = self._total()
        record = {"seq": seq, "token": token, "start": start, "state": "running",
                  "exit": None, "output": "", "timeout": timeout,
                  "started_at": _now(), "last_len": -1}
        self.pending[seq] = record
        self.records[seq] = record
        if not command.endswith("\n"):
            command += "\n"
        self.write(command)
        if not self.prompt_mode:
            # Line mode only: queue the sentinel printf after the command.
            # (In prompt mode PROMPT_COMMAND prints the sentinel itself, so
            # nothing extra is queued into stdin for foreground programs.)
            self.write(f"printf '\\n__ARENA_DONE_{token}__:%s\\n' \"$?\"\n")
        return record

    def collect(self) -> None:
        if self.prompt_mode:
            self._collect_prompt()
            return
        with self.lock:
            buf_snapshot = self.buf
            base = self.base
        for seq, record in list(self.pending.items()):
            m = SENTINEL_RE.search(buf_snapshot, max(0, record["start"] - base))
            if m and m.group(1) == record["token"]:
                end_abs = base + m.start()
                record["output"] = _cleanse(self._slice(record["start"], end_abs))
                record["exit"] = int(m.group(2))
                record["state"] = "done"
                del self.pending[seq]
            elif self.exited:
                record["output"] = _cleanse(self._slice(record["start"]))
                record["state"] = "error"
                record["exit"] = self.exit_code
                del self.pending[seq]

    def _collect_prompt(self) -> None:
        """Assign each session-token sentinel (printed by PROMPT_COMMAND
        after every command) to the oldest pending exec, FIFO."""
        with self.lock:
            buf_snapshot = self.buf
            base = self.base
        idx = max(0, self.scan_abs - base)
        for m in SENTINEL_RE.finditer(buf_snapshot, idx):
            if m.group(1) != self.token:
                continue
            self.scan_abs = base + m.end()
            if not self.pending:
                continue
            seq = next(iter(self.pending))
            record = self.pending.pop(seq)
            record["output"] = _cleanse(self._slice(record["start"], base + m.start()))
            record["exit"] = int(m.group(2))
            record["state"] = "done"
        if self.exited:
            for seq, record in list(self.pending.items()):
                record["output"] = _cleanse(self._slice(record["start"]))
                record["state"] = "error"
                record["exit"] = self.exit_code
                del self.pending[seq]

    def wait_record(self, seq: int, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        record = self.records[seq]
        while record["state"] == "running" and time.monotonic() < deadline:
            self.collect()
            if record["state"] != "running":
                break
            time.sleep(0.05)
        self.collect()
        return record

    def snapshot(self, seq: int) -> dict | None:
        self.collect()
        record = self.records.get(seq)
        if record is None:
            return None
        if record["state"] == "running":
            out = _cleanse(self._slice(record["start"]))
        else:
            out = record["output"]
        dropped = 0
        if len(out) > OUTPUT_RESULT_CAP:
            dropped = len(out) - OUTPUT_RESULT_CAP
            out = out[-OUTPUT_RESULT_CAP:]
        result = {"seq": seq, "session": self.name, "type": "exec",
                  "state": record["state"], "ok": record["state"] == "done" and record["exit"] == 0,
                  "exit": record["exit"], "output": out,
                  "started_at": record["started_at"], "updated_at": _now()}
        if dropped:
            result["output_truncated_head_chars"] = dropped
        return result

    def unread_output(self) -> str:
        out = _cleanse(self._slice(self.reported_offset))
        if len(out) > OUTPUT_RESULT_CAP:
            out = out[-OUTPUT_RESULT_CAP:]
        with self.lock:
            self.reported_offset = self._total()
        return out


# --------------------------------------------------------------------------
# Frame handling
# --------------------------------------------------------------------------
class SessionManager:
    def __init__(self, box: DriveBox, compose_file: str, work_dir: str, run_id: str):
        self.box = box
        self.compose_file = compose_file
        self.work_dir = work_dir
        self.run_id = run_id or ""
        self.sessions: dict[str, Session] = {}

    def close_all(self):
        for sess in list(self.sessions.values()):
            sess.close()
        self.sessions.clear()

    def _session(self, name: str, target: str) -> Session:
        if target not in TARGETS:
            raise ValueError(f"unknown target {target!r}; allowed: {sorted(TARGETS)}")
        sess = self.sessions.get(name)
        if sess is not None:
            if sess.target != target:
                raise ValueError(f"session {name!r} already bound to target {sess.target!r}")
            if sess.exited:
                raise RuntimeError(f"session {name!r} has exited; close it or pick a new name")
            return sess
        sess = Session(name, target, self.compose_file, self.work_dir)
        self.sessions[name] = sess
        return sess

    def _container_id(self, target: str) -> str:
        res = subprocess.run(["docker", "compose", "-f", self.compose_file, "ps", "-q", target],
                             capture_output=True, text=True, timeout=30)
        cid = (res.stdout or "").strip()
        if res.returncode != 0 or not cid:
            raise RuntimeError(f"no container id for service {target!r}")
        return cid

    def _upload(self, frame: dict, sess_name: str) -> dict:
        drive_path = str(frame.get("drive_path") or "")
        container_path = str(frame.get("container_path") or "")
        target = str(frame.get("target") or "artex")
        if not drive_path or ".." in Path(drive_path).parts:
            raise ValueError("upload requires a mailbox-relative drive_path")
        if not container_path:
            raise ValueError("upload requires container_path")
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            tmp = Path(fh.name)
        try:
            self.box.download(drive_path, tmp)
            digest = _sha256_file(tmp)
            size = tmp.stat().st_size
            if target == "host":
                dest = Path(container_path)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(tmp, dest)
            else:
                cid = self._container_id(target)
                res = subprocess.run(["docker", "cp", str(tmp), f"{cid}:{container_path}"],
                                     capture_output=True, text=True, timeout=600)
                if res.returncode != 0:
                    raise RuntimeError(f"docker cp in failed: {(res.stderr or '')[-300:]}")
            mode = frame.get("mode")
            if mode:
                subprocess.run(["docker", "compose", "-f", self.compose_file, "exec", "-T",
                                target, "chmod", str(mode), container_path],
                               capture_output=True, text=True, timeout=60)
        finally:
            tmp.unlink(missing_ok=True)
        return {"state": "done", "ok": True, "target": target,
                "drive_path": drive_path, "container_path": container_path,
                "size": size, "sha256": digest}

    def _download(self, frame: dict, sess_name: str) -> dict:
        container_path = str(frame.get("container_path") or "")
        target = str(frame.get("target") or "artex")
        if not container_path:
            raise ValueError("download requires container_path")
        drive_path = str(frame.get("drive_path") or
                         f"files/out/{Path(container_path).name or 'artifact'}")
        if ".." in Path(drive_path).parts:
            raise ValueError("drive_path must stay inside the mailbox")
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            tmp = Path(fh.name)
        try:
            if target == "host":
                shutil.copyfile(container_path, tmp)
            else:
                cid = self._container_id(target)
                res = subprocess.run(["docker", "cp", f"{cid}:{container_path}", str(tmp)],
                                     capture_output=True, text=True, timeout=600)
                if res.returncode != 0:
                    raise RuntimeError(f"docker cp out failed: {(res.stderr or '')[-300:]}")
            digest = _sha256_file(tmp)
            size = tmp.stat().st_size
            self.box.upload(tmp, drive_path)
        finally:
            tmp.unlink(missing_ok=True)
        return {"state": "done", "ok": True, "target": target,
                "drive_path": drive_path, "container_path": container_path,
                "size": size, "sha256": digest}

    def _api(self, frame: dict) -> dict:
        op = {"type": "api", "method": frame.get("method", "GET"),
              "path": frame.get("path", "")}
        if frame.get("body") is not None:
            op["body"] = frame["body"]
        if frame.get("json") is not None:
            op["json"] = frame["json"]
        if frame.get("timeout") is not None:
            op["timeout"] = frame["timeout"]
        budget = min(float(frame.get("timeout") or 60) + 30, MAX_FRAME_TIMEOUT)
        base = os.environ.get("ARTEX_LOCAL_URL", "http://127.0.0.1:8787")
        executor = arena_ops.Executor(base, self.compose_file, self.work_dir, budget)
        res = executor.run_op(0, op)
        return {"state": "done", "ok": bool(res.get("ok")), "api_result": res}

    def handle_frame(self, session_name: str, seq: int, frame: dict) -> dict:
        """Execute one frame; returns the result dict (exec may be running)."""
        ftype = str(frame.get("type") or "")
        base = {"seq": seq, "session": session_name, "type": ftype, "updated_at": _now()}
        try:
            if frame.get("run_id") and str(frame["run_id"]) != self.run_id:
                raise ValueError("run_id mismatch; frame not executed")
            if arena_ops._is_expired(frame):
                raise ValueError("frame expired; not executed")
            target = str(frame.get("target") or
                         (self.sessions[session_name].target if session_name in self.sessions else "artex"))

            if ftype == "open":
                self._session(session_name, target)
                return {**base, "state": "done", "ok": True, "target": target, "output": ""}
            if ftype == "exec":
                command = str(frame.get("command") or "")
                if not command.strip():
                    raise ValueError("exec requires a non-empty command")
                if len(command) > 60000:
                    raise ValueError("exec command too long")
                try:
                    timeout = float(frame.get("timeout") or 120)
                except (TypeError, ValueError):
                    timeout = 120.0
                timeout = max(1.0, min(timeout, MAX_FRAME_TIMEOUT))
                sess = self._session(session_name, target)
                sess.start_exec(seq, command, timeout)
                if frame.get("block"):
                    sess.wait_record(seq, timeout)
                result = sess.snapshot(seq)
                result["target"] = target
                return result
            if ftype == "stdin":
                sess = self._session(session_name, target)
                sess.write(str(frame.get("text") or ""))
                return {**base, "state": "done", "ok": True, "target": target,
                        "output": sess.unread_output()}
            if ftype == "poll":
                for_seq = frame.get("for_seq")
                sess = self.sessions.get(session_name)
                snap = sess.snapshot(int(for_seq)) if sess is not None and for_seq is not None else None
                if snap is None:
                    raise ValueError(f"no exec record for seq {for_seq!r} in session {session_name!r}")
                return snap
            if ftype == "signal":
                sess = self._session(session_name, target)
                raw = frame.get("signal", "INT")
                if isinstance(raw, int):
                    sig = raw
                else:
                    sig = getattr(signal, f"SIG{str(raw).upper().lstrip('SIG')}", signal.SIGINT)
                sess.send_signal(int(sig))
                return {**base, "state": "done", "ok": True, "target": target, "output": ""}
            if ftype == "close":
                sess = self.sessions.pop(session_name, None)
                if sess is not None:
                    sess.close()
                return {**base, "state": "done", "ok": True, "output": ""}
            if ftype == "upload":
                return {**base, **self._upload(frame, session_name)}
            if ftype == "download":
                return {**base, **self._download(frame, session_name)}
            if ftype == "api":
                return {**base, **self._api(frame)}
            raise ValueError(f"unknown frame type {ftype!r}")
        except Exception as exc:
            return {**base, "state": "error", "ok": False, "output": "",
                    "error": str(exc)[:500], "updated_at": _now()}

    def running_updates(self) -> list[tuple[str, int, dict]]:
        out = []
        for name, sess in self.sessions.items():
            sess.collect()
            for seq, record in sess.records.items():
                if record["state"] != "running" and record.get("final_written"):
                    continue
                snap = sess.snapshot(seq)
                if snap is None:
                    continue
                changed = len(snap.get("output", "")) != record.get("last_len")
                newly_final = snap.get("state") != "running"
                if changed or newly_final:
                    record["last_len"] = len(snap.get("output", ""))
                    if newly_final:
                        record["final_written"] = True
                    out.append((name, seq, snap))
        return out


# --------------------------------------------------------------------------
# Daemon loop
# --------------------------------------------------------------------------
class Daemon:
    def __init__(self, box: DriveBox, manager: SessionManager, state_file: Path):
        self.box = box
        self.manager = manager
        self.state_file = state_file
        self.processed: dict[str, set[int]] = {}
        self._load_state()
        self._seed_from_results()

    def _load_state(self):
        try:
            doc = json.loads(self.state_file.read_text())
            for sess, seqs in (doc.get("processed") or {}).items():
                self.processed[str(sess)] = {int(s) for s in seqs}
        except Exception:
            pass

    def _save_state(self):
        doc = {"processed": {k: sorted(v) for k, v in self.processed.items()}}
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc) + "\n")
        os.replace(tmp, self.state_file)

    def _seed_from_results(self):
        for rel in self.box.list_files("res"):
            parts = Path(rel).parts
            if len(parts) >= 3 and parts[-1].endswith(".json"):
                try:
                    self.processed.setdefault(parts[-2], set()).add(int(Path(parts[-1]).stem))
                except ValueError:
                    pass

    def _write_result(self, session: str, seq: int, result: dict):
        self.box.upload_text(f"res/{session}/{seq:06d}.json", json.dumps(result, indent=2) + "\n")

    def _process_once(self) -> dict:
        paused = False
        try:
            paused = self.box.exists("kill")
        except Exception as exc:
            print(f"arena_control: kill check failed: {exc}", file=sys.stderr)
        handled = 0
        if not paused:
            for rel in self.box.list_files("cmd"):
                parts = Path(rel).parts
                if len(parts) < 3 or not parts[-1].endswith(".json"):
                    continue
                session = parts[-2]
                try:
                    seq = int(Path(parts[-1]).stem)
                except ValueError:
                    continue
                if seq in self.processed.get(session, set()):
                    continue
                with tempfile.NamedTemporaryFile(delete=False) as fh:
                    tmp = Path(fh.name)
                try:
                    try:
                        self.box.download(rel, tmp, timeout=120)
                        frame = json.loads(tmp.read_text())
                        if not isinstance(frame, dict):
                            raise ValueError("frame is not a JSON object")
                    except Exception as exc:
                        result = {"seq": seq, "session": session, "type": "",
                                  "state": "error", "ok": False, "output": "",
                                  "error": f"unreadable frame: {exc}"[:500],
                                  "updated_at": _now()}
                        self._write_result(session, seq, result)
                        self.processed.setdefault(session, set()).add(seq)
                        self._save_state()
                        continue
                    result = self.manager.handle_frame(session, seq, frame)
                    self._write_result(session, seq, result)
                    self.processed.setdefault(session, set()).add(seq)
                    self._save_state()
                    handled += 1
                finally:
                    tmp.unlink(missing_ok=True)
            for session, seq, result in self.manager.running_updates():
                try:
                    self._write_result(session, seq, result)
                except Exception as exc:
                    print(f"arena_control: running update failed: {exc}", file=sys.stderr)
        return {"paused": paused, "handled": handled}

    def _heartbeat(self, paused: bool):
        doc = {"updated_at": _now(), "run_id": self.manager.run_id,
               "status": "paused_by_kill" if paused else "running",
               "pid": os.getpid(),
               "sessions": [{"name": s.name, "target": s.target, "exited": s.exited}
                            for s in self.manager.sessions.values()]}
        self.box.upload_text("heartbeat.json", json.dumps(doc, indent=2) + "\n")

    def run(self, poll_seconds: float, max_loops: int, heartbeat_every: int = 3):
        loops = 0
        while True:
            try:
                info = self._process_once()
                if loops % max(1, heartbeat_every) == 0:
                    self._heartbeat(info["paused"])
            except Exception as exc:
                print(f"arena_control: loop error: {exc}", file=sys.stderr)
            loops += 1
            if max_loops and loops >= max_loops:
                break
            time.sleep(max(0.01, poll_seconds))
        self.manager.close_all()


def build_box(args) -> DriveBox:
    if args.local_root:
        return DriveBox(args.local_root, None, args.rclone_config)
    remote_base = f"{args.remote_dir.rstrip('/')}/{args.base.lstrip('/')}"
    return DriveBox(None, remote_base, args.rclone_config)


def main() -> int:
    ap = argparse.ArgumentParser(description="Arena Container Control daemon (v2 bridge)")
    ap.add_argument("--remote-dir", default=os.environ.get("ARTEX_DRIVE_REMOTE", "gdrive:own_artex_state"))
    ap.add_argument("--base", default="control/arena/v2")
    ap.add_argument("--rclone-config", default=os.environ.get("ARTEX_RCLONE_CONFIG", "/tmp/artex-rclone.conf"))
    ap.add_argument("--local-root", default="", help="local mailbox root (tests/dev; overrides remote)")
    ap.add_argument("--compose-file", default="docker-compose.deploy.yml")
    ap.add_argument("--work-dir", default=".")
    ap.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    ap.add_argument("--poll-seconds", type=float, default=10)
    ap.add_argument("--state-file", default="/tmp/arena-control-state.json")
    ap.add_argument("--heartbeat-every", type=int, default=3)
    ap.add_argument("--max-loops", type=int, default=0, help="0 = run forever")
    args = ap.parse_args()

    box = build_box(args)
    manager = SessionManager(box, args.compose_file, args.work_dir, args.run_id)
    daemon = Daemon(box, manager, Path(args.state_file))

    def _stop(*_a):
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
    except Exception:
        pass
    try:
        daemon.run(args.poll_seconds, args.max_loops, args.heartbeat_every)
    except KeyboardInterrupt:
        manager.close_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
