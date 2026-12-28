#!/usr/bin/env python3
"""Live ARTEX session status (Drive `control/status.json` + run summary).

The session workflow keeps a small JSON status document on the runner and
periodically uploads it to Google Drive (`own_artex_state/control/status.json`)
so the current phase, URL, restored snapshot, last checkpoint, save errors,
HackerOne health and toolchain state are visible without digging through logs.

Usage (workflow):
  python3 scripts/session_status.py update --file /tmp/artex-status.json \
      --set phase=running --set checkpoint_failures=0 \
      --upload --rclone-config /tmp/artex-rclone.conf --remote "$ARTEX_DRIVE_REMOTE"
  python3 scripts/session_status.py summary --file /tmp/artex-status.json >> "$GITHUB_STEP_SUMMARY"
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_FILE = os.environ.get("ARTEX_STATUS_FILE", "/tmp/artex-status.json")
MAX_ERRORS = 20


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


_INT_RE = re.compile(r"^-?\d+$")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")


def parse_value(raw: str):
    """Parse a --set value: bool/int/float/null/JSON, else plain string."""
    low = raw.strip().lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "none", "~"):
        return None
    if _INT_RE.match(raw.strip()):
        try:
            return int(raw.strip())
        except ValueError:
            pass
    if _FLOAT_RE.match(raw.strip()):
        try:
            return float(raw.strip())
        except ValueError:
            pass
    if raw[:1] in ("{", "["):
        try:
            return json.loads(raw)
        except Exception:
            pass
    return raw


def load_status(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text())
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def save_status(path: Path, status: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(status, indent=2, sort_keys=True) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(data)
    os.replace(tmp, path)


def append_error(status: dict, message: str) -> None:
    errors = status.get("errors")
    if not isinstance(errors, list):
        errors = []
    errors.append({"at": now_iso(), "message": str(message)[:500]})
    status["errors"] = errors[-MAX_ERRORS:]
    status["last_error"] = str(message)[:500]
    status["last_error_at"] = status["errors"][-1]["at"]


def apply_env_context(status: dict) -> None:
    status.setdefault("run_id", os.environ.get("GITHUB_RUN_ID", ""))
    status.setdefault("run_attempt", os.environ.get("GITHUB_RUN_ATTEMPT", ""))
    status.setdefault("workflow", os.environ.get("GITHUB_WORKFLOW", ""))
    status.setdefault("repo", os.environ.get("GITHUB_REPOSITORY", ""))
    status.setdefault("sha", os.environ.get("GITHUB_SHA", ""))
    status.setdefault("actor", os.environ.get("GITHUB_ACTOR", ""))
    status.setdefault("run_url", (
        f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        if os.environ.get("GITHUB_REPOSITORY") and os.environ.get("GITHUB_RUN_ID") else ""
    ))


def h1_fields_from_health(path: Path) -> dict:
    try:
        health = json.loads(path.read_text())
    except Exception:
        return {"hackerone_verdict": "unavailable"}
    if not isinstance(health, dict):
        return {"hackerone_verdict": "unavailable"}
    sync = health.get("sync_reports") or {}
    programs = health.get("programs") or {}
    return {
        "hackerone_verdict": health.get("h1_verdict") or health.get("verdict") or "unknown",
        "hackerone_programs_checked": len(programs) if isinstance(programs, dict) else 0,
        "hackerone_reports_synced": sync.get("report_count") if isinstance(sync, dict) else None,
        "hackerone_submit_queue_pending": health.get("submit_queue_pending"),
        "hackerone_checked_at": health.get("generated_at") or now_iso(),
    }


def upload_status(path: Path, rclone_config: str, remote_dir: str) -> bool:
    """Copy the status file to Drive control/status.json (best effort)."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import snapshot_manager as sm  # local import: only needed for upload

        cfg = Path(rclone_config)
        resolved = sm.resolve_remote_dir(cfg, remote_dir)
        control = sm.remote_path(resolved, "control")
        subprocess.run(["rclone", "--config", str(cfg), "mkdir", control],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        res = subprocess.run(
            ["rclone", "--config", str(cfg), "--timeout", "60s", "copyto",
             str(path), sm.remote_path(resolved, "control/status.json")],
            capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            print(f"WARN: status upload failed: {(res.stderr or res.stdout or '').strip()[-300:]}",
                  file=sys.stderr)
            return False
        return True
    except Exception as exc:  # never let status break a session
        print(f"WARN: status upload failed: {exc}", file=sys.stderr)
        return False


def render_summary(status: dict, *, show_url: bool = False) -> str:
    lines = ["### ARTEX session status", ""]
    rows = [
        ("Phase", status.get("phase")),
        ("Updated (UTC)", status.get("updated_at")),
        ("Run", status.get("run_url") or status.get("run_id")),
        ("Restored snapshot", status.get("restored_snapshot_id")),
        ("Published snapshot", status.get("published_snapshot_id")),
        ("Last checkpoint", status.get("last_checkpoint_at")),
        ("Last checkpoint result", status.get("last_checkpoint_result")),
        ("Checkpoint failures (consecutive)", status.get("checkpoint_failures")),
        ("Final save", status.get("final_save_result")),
        ("HackerOne verdict", status.get("hackerone_verdict")),
        ("HackerOne reports synced", status.get("hackerone_reports_synced")),
        ("Toolchain", status.get("toolchain_status")),
        ("Power-up", status.get("powerup_status")),
        ("Arena ops last batch", status.get("arena_ops_last_id")),
        ("Arena ops last executed", status.get("arena_ops_last_executed_at")),
        ("Arena control daemon", status.get("arena_control_status")),
        ("Tor egress", status.get("tor_egress_status")),
        ("Tor exit IP", status.get("tor_egress_ip")),
        ("Tor IP rotated", status.get("tor_egress_rotated_at")),
        ("Emergency SSH", status.get("ssh_status")),
        ("SSH command", status.get("ssh_command")),
    ]
    if show_url and status.get("url"):
        rows.insert(2, ("URL (tailnet)", status.get("url")))
    for label, value in rows:
        if value not in (None, ""):
            lines.append(f"- **{label}:** `{value}`")
    if status.get("last_error"):
        lines.append(f"- **Last error:** {status['last_error']}")
    errors = status.get("errors") or []
    if errors:
        lines += ["", f"Recorded errors: {len(errors)} (latest first in Drive `control/status.json`)."]
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="ARTEX live session status helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--file", default=DEFAULT_FILE, help="local status JSON path")

    up = sub.add_parser("update")
    common(up)
    up.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                    help="field to set (repeatable); values parse as bool/int/float/null/JSON/string")
    up.add_argument("--error", default="", help="append an error entry")
    up.add_argument("--h1-health-file", default="", help="bounty_session_health.json to summarise into status")
    up.add_argument("--upload", action="store_true", help="also upload to Drive control/status.json")
    up.add_argument("--rclone-config", default=os.environ.get("ARTEX_RCLONE_CONFIG", "/tmp/artex-rclone.conf"))
    up.add_argument("--remote", default=os.environ.get("ARTEX_DRIVE_REMOTE", "gdrive:own_artex_state"))

    sh = sub.add_parser("show")
    common(sh)

    sm_ = sub.add_parser("summary")
    common(sm_)
    sm_.add_argument("--show-url", action="store_true", help="include the tailnet URL in the summary")
    return p


def main() -> int:
    args = build_parser().parse_args()
    path = Path(args.file)
    if args.cmd == "show":
        print(json.dumps(load_status(path), indent=2, sort_keys=True))
        return 0
    if args.cmd == "summary":
        print(render_summary(load_status(path), show_url=args.show_url), end="")
        return 0
    # update
    status = load_status(path)
    apply_env_context(status)
    status.setdefault("started_at", now_iso())
    for item in args.set:
        if "=" not in item:
            print(f"WARN: ignoring --set without '=': {item!r}", file=sys.stderr)
            continue
        key, raw = item.split("=", 1)
        status[key.strip()] = parse_value(raw)
    if args.h1_health_file:
        status.update(h1_fields_from_health(Path(args.h1_health_file)))
    if args.error:
        append_error(status, args.error)
    status["updated_at"] = now_iso()
    save_status(path, status)
    print(f"STATUS phase={status.get('phase', '')} updated_at={status['updated_at']}")
    if args.upload:
        upload_status(path, args.rclone_config, args.remote)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
