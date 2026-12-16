#!/usr/bin/env python3
"""ARTEX-side controller for persistent analysis labs (Artex-Lab repo + Drive).

Environment:
  ARTEX_DRIVE_REMOTE              Drive remote root (default: gdrive:)
  ARTEX_DRIVE_RCLONE_CONFIG_FILE  rclone config path (default: /run/artex/rclone.conf)
  ARTEX_LAB_PAT                   GitHub PAT able to dispatch the lab repo workflows
  ARTEX_LAB_REPO                  Lab repo (default: sgpt1906-ui/Artex-Lab)
  ARTEX_LAB_STATE_DIR             Local metadata dir (default: /app/data/lab_sessions)
"""
from __future__ import annotations

import argparse
import base64
import configparser
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

MAX_DOWNLOAD = 10 * 1024 * 1024
LABS = ("static", "android", "windows")


class LabError(RuntimeError):
    pass


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def drive_remote() -> str:
    """Lab Drive root (always the remote root, e.g. "gdrive:" / "artex:").

    Uses ARTEX_LAB_DRIVE_REMOTE (default gdrive:), never ARTEX_DRIVE_REMOTE which
    may carry the snapshot state subfolder (e.g. gdrive:own_artex_state). When the
    requested remote name is missing from rclone.conf (the repo secret uses
    [artex] while our tooling defaults to gdrive:), resolve to the single
    drive-type section so both sides address the same Drive root.
    """
    raw = env("ARTEX_LAB_DRIVE_REMOTE", "gdrive:").strip() or "gdrive:"
    name, sep, rest = raw.partition(":")
    name = name.strip()
    cfg = rclone_cfg()
    try:
        cp = configparser.ConfigParser(interpolation=None)
        cp.read_string(Path(cfg).read_text(encoding="utf-8-sig", errors="replace"))
        sections = cp.sections()
        if name and name not in sections:
            drives = [x for x in sections if cp.get(x, "type", fallback="").strip() == "drive"]
            if len(drives) == 1:
                name = drives[0]
                sep = ":"
    except Exception:
        pass
    if not sep:
        sep, rest = ":", ""
    return f"{name}:{rest}".rstrip("/")


def rclone_cfg() -> str:
    return env("ARTEX_DRIVE_RCLONE_CONFIG_FILE", "/run/artex/rclone.conf")


def lab_repo() -> str:
    return env("ARTEX_LAB_REPO", "sgpt1906-ui/Artex-Lab")


def state_dir() -> Path:
    p = Path(env("ARTEX_LAB_STATE_DIR", "/app/data/lab_sessions"))
    try:
        p.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return p


def rclone(*args: str, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess:
    cmd = ["rclone", "--config", rclone_cfg(), *args]
    res = subprocess.run(cmd, input=input_text, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise LabError(f"rclone {args[0]} failed ({res.returncode}): {(res.stderr or '').strip()[:400]}")
    return res


def github(method: str, path: str, body: dict | None = None) -> dict:
    token = env("ARTEX_LAB_PAT")
    if not token:
        raise LabError("ARTEX_LAB_PAT is not configured")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"https://api.github.com{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "artex-labs/1.0",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        body_txt = exc.read().decode("utf-8", "replace")[:300]
        raise LabError(f"GitHub API {method} {path} -> HTTP {exc.code}: {body_txt}") from None
    except Exception as exc:
        raise LabError(f"GitHub API {method} {path} failed: {exc}") from None


def session_prefix(sid: str) -> str:
    return f"{drive_remote()}/artex_labs/sessions/{sid}"


def capabilities() -> dict:
    available = [l for l in LABS if (Path("/app") / "lab").exists() or True]
    return {
        "labs": available,
        "repo": lab_repo(),
        "drive_remote": drive_remote(),
        "state_dir": str(state_dir()),
    }


def _remember(sid: str, meta: dict) -> None:
    try:
        (state_dir() / f"{sid}.json").write_text(json.dumps(meta, indent=2) + "\n")
    except OSError:
        pass


def dispatch_session(lab: str, minutes: int = 330) -> str:
    if lab not in LABS:
        raise LabError(f"unknown lab {lab!r}; expected one of {LABS}")
    sid = str(uuid.uuid4())
    github(
        "POST",
        f"/repos/{lab_repo()}/actions/workflows/lab-session.yml/dispatches",
        {"ref": "main", "inputs": {"session_id": sid, "lab": lab, "minutes": str(int(minutes))}},
    )
    _remember(sid, {"session_id": sid, "lab": lab, "minutes": int(minutes), "created_at": time.time()})
    return sid


def start(lab: str, minutes: int = 330, files: list[str] | None = None) -> dict:
    sid = dispatch_session(lab, minutes)
    uploaded = []
    for f in files or []:
        uploaded.append(upload(sid, f))
    return {"session_id": sid, "lab": lab, "minutes": int(minutes), "uploaded": uploaded}


def status(sid: str) -> dict:
    res = rclone("cat", f"{session_prefix(sid)}/status.json", check=False)
    if res.returncode != 0 or not (res.stdout or "").strip():
        return {"session_id": sid, "state": "pending", "message": "no status object yet"}
    try:
        return json.loads(res.stdout)
    except Exception:
        return {"session_id": sid, "state": "unknown", "raw": res.stdout[:200]}


def _next_seq(sid: str) -> int:
    res = rclone("lsf", f"{session_prefix(sid)}/cmd", "--files-only", check=False)
    max_seq = 0
    for name in (res.stdout or "").splitlines():
        try:
            max_seq = max(max_seq, int(Path(name).stem))
        except ValueError:
            continue
    return max_seq + 1


def _upload_text(remote: str, text: str) -> None:
    with tempfile.NamedTemporaryFile("w", delete=False) as fh:
        fh.write(text)
        tmp = fh.name
    try:
        rclone("copyto", tmp, remote)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def exec_cmd(sid: str, command: str, timeout_s: int = 120) -> dict:
    uuid.UUID(sid)  # reject malformed ids
    seq = _next_seq(sid)
    payload = {"seq": seq, "command": command, "timeout_s": int(timeout_s)}
    _upload_text(f"{session_prefix(sid)}/cmd/{seq:06d}.json", json.dumps(payload))
    deadline = time.time() + int(timeout_s) + 90
    out_path = f"{session_prefix(sid)}/out/{seq:06d}.json"
    while time.time() < deadline:
        res = rclone("cat", out_path, check=False)
        if res.returncode == 0 and (res.stdout or "").strip():
            out = json.loads(res.stdout)
            out.setdefault("session_id", sid)
            out.setdefault("seq", seq)
            return out
        time.sleep(3)
    raise LabError(f"command {seq} timed out waiting for lab result (session {sid})")


def upload(sid: str, local_path: str, remote_name: str | None = None) -> dict:
    p = Path(local_path)
    if not p.is_file():
        raise LabError(f"local file not found: {local_path}")
    name = remote_name or p.name
    if "/" in name or "\\" in name or name in ("", ".", ".."):
        raise LabError("remote_name must be a plain file name")
    rclone("copyto", str(p), f"{session_prefix(sid)}/input/{name}")
    return {"session_id": sid, "name": name, "bytes": p.stat().st_size}


def download_file(sid: str, remote_rel: str, local_path: str) -> dict:
    cmd = f"base64 -w0 -- {remote_rel}"
    out = exec_cmd(sid, cmd, timeout_s=120)
    if out.get("exit") != 0:
        raise LabError(f"download failed: {out.get('stderr', '')[:300]}")
    raw = base64.b64decode(out.get("stdout", "").strip())
    if len(raw) > MAX_DOWNLOAD:
        raise LabError(f"file exceeds {MAX_DOWNLOAD} bytes; use Drive input sync or chunked commands")
    Path(local_path).write_bytes(raw)
    return {"session_id": sid, "path": local_path, "bytes": len(raw)}


def checkpoint(sid: str) -> dict:
    marker = f"{session_prefix(sid)}/checkpoint/{uuid.uuid4()}"
    _upload_text(marker, "{}\n")
    return {"session_id": sid, "checkpoint_requested": True}


def stop(sid: str) -> dict:
    _upload_text(f"{session_prefix(sid)}/stop", json.dumps({"requested_at": time.time()}))
    return {"session_id": sid, "stop_requested": True}


def rebuild(lab: str = "all") -> dict:
    if lab not in (*LABS, "all"):
        raise LabError("lab must be static, android, windows or all")
    github(
        "POST",
        f"/repos/{lab_repo()}/actions/workflows/build-lab-images.yml/dispatches",
        {"ref": "main", "inputs": {"lab": lab}},
    )
    return {"dispatched": "build-lab-images.yml", "lab": lab}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="ARTEX persistent lab controller")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("start")
    p.add_argument("--lab", required=True, choices=LABS)
    p.add_argument("--minutes", type=int, default=330)
    p.add_argument("--file", action="append", default=[])
    p = sub.add_parser("exec")
    p.add_argument("--session-id", required=True)
    p.add_argument("--command", required=True)
    p.add_argument("--timeout-s", type=int, default=120)
    p = sub.add_parser("status")
    p.add_argument("--session-id", required=True)
    p = sub.add_parser("stop")
    p.add_argument("--session-id", required=True)
    p = sub.add_parser("checkpoint")
    p.add_argument("--session-id", required=True)
    p = sub.add_parser("upload")
    p.add_argument("--session-id", required=True)
    p.add_argument("--local-path", required=True)
    p.add_argument("--remote-name", default=None)
    p = sub.add_parser("download")
    p.add_argument("--session-id", required=True)
    p.add_argument("--remote-path", required=True)
    p.add_argument("--local-path", required=True)
    p = sub.add_parser("rebuild")
    p.add_argument("--lab", default="all")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "start":
            result = start(args.lab, args.minutes, args.file)
        elif args.cmd == "exec":
            result = exec_cmd(args.session_id, args.command, args.timeout_s)
        elif args.cmd == "status":
            result = status(args.session_id)
        elif args.cmd == "stop":
            result = stop(args.session_id)
        elif args.cmd == "checkpoint":
            result = checkpoint(args.session_id)
        elif args.cmd == "upload":
            result = upload(args.session_id, args.local_path, args.remote_name)
        elif args.cmd == "download":
            result = download_file(args.session_id, args.remote_path, args.local_path)
        elif args.cmd == "rebuild":
            result = rebuild(args.lab)
        else:
            raise LabError("unknown command")
        print(json.dumps(result))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
