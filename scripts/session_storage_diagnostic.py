#!/usr/bin/env python3
"""Owner-dispatched session persistence diagnostic; no ARTEX runtime required.

Reads quota and exercises one non-secret, run-specific object only. Never reads
snapshots, deletes existing backups, prints remote error bodies or loads age keys.
"""
import configparser
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time


def classify(text):
    lowered = text.lower()
    for category, terms in (
        ("storage_quota", ("storagequotaexceeded", "storage quota", "quota exceeded", "not enough storage")),
        ("rate_limit", ("ratelimitexceeded", "userratelimitexceeded", "too many requests", "429")),
        ("authentication", ("invalid_grant", "token has been expired", "unauthorized", "401")),
        ("permission", ("insufficientfilepermissions", "permission denied", "403", "forbidden")),
        ("network", ("timeout", "timed out", "no such host", "connection reset")),
    ):
        if any(term in lowered for term in terms):
            return category
    return "unclassified_provider_failure"


def main():
    result = {"scope": "session_storage_only", "application_started": False}
    watch_raw = os.environ.get("ARTEX_STORAGE_WATCH_SECONDS", "0")
    if not watch_raw.isdecimal() or not 0 <= int(watch_raw) <= 1800:
        raise RuntimeError("storage watch must be between zero and 1800 seconds")
    watch_seconds = int(watch_raw)
    with tempfile.TemporaryDirectory(prefix="artex-storage-diag-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        config = root / "rclone.conf"
        config.write_text(os.environ.pop("ARTEX_DRIVE_RCLONE_CONFIG", ""))
        config.chmod(0o600)
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(config)
        remote = os.environ.get("ARTEX_DRIVE_REMOTE", "gdrive:own_artex_state")
        name, suffix = remote.split(":", 1)
        if name not in parser.sections() and name == "gdrive":
            names = [section for section in parser.sections() if parser.get(section, "type", fallback="") == "drive"]
            if len(names) != 1:
                raise RuntimeError("one configured Drive remote required")
            name = names[0]
        if name not in parser.sections() or parser.get(name, "type", fallback="") != "drive":
            raise RuntimeError("configured Drive remote required")
        remote = name + ":" + suffix

        def call(args):
            try:
                completed = subprocess.run(["rclone", "--config", str(config), "--retries", "1",
                    "--low-level-retries", "1", *args], capture_output=True, text=True, timeout=90)
            except subprocess.TimeoutExpired:
                return False, "timeout", ""
            if completed.returncode:
                return False, classify(completed.stderr + completed.stdout), ""
            return True, None, completed.stdout

        ok, error, output = call(["about", name + ":", "--json"])
        result["quota_read"] = {"ok": ok, "error_category": error}
        if ok:
            data = json.loads(output)
            result["quota_bytes"] = {key: data[key] for key in ("total", "used", "free", "trashed")
                                     if type(data.get(key)) is int}
        run_id = os.environ["GITHUB_RUN_ID"]
        attempt = os.environ["GITHUB_RUN_ATTEMPT"]
        if not run_id.isdigit() or not attempt.isdigit():
            raise RuntimeError("numeric run identity required")
        target = remote.rstrip("/") + "/control/storage-probe-" + run_id + "-" + attempt + ".txt"
        probe = root / "probe.txt"
        probe.write_text("ARTEX non-secret session storage probe\n")
        ok, error, _ = call(["copyto", str(probe), target, "--immutable"])
        result["upload_probe"] = {"ok": ok, "error_category": error}
        # A timed-out upload may have succeeded: inspect/clean this exact identity
        # rather than uploading under a new name or touching existing backups.
        exists, _, _ = call(["lsjson", target, "--stat"])
        result["probe_observed_after_upload"] = exists
        if exists:
            removed, error, _ = call(["deletefile", target])
            result["probe_cleanup"] = {"ok": removed, "error_category": error}
        if watch_seconds:
            # Read-only quota watch: never retry the upload or mutate snapshots.
            # Main-state reserve currently rounds up to 768 MiB; this watch is
            # advisory. Startup computes its own reserve from latest.json.
            required = 768 * 1024 * 1024
            end = time.monotonic() + watch_seconds
            last_free = None
            observations = 0
            while True:
                ok, error, output = call(["about", name + ":", "--json"])
                observations += 1
                current = json.loads(output).get("free") if ok else None
                enough = type(current) is int and current >= required
                result["capacity_watch"] = {"observations": observations, "free_bytes": current,
                    "advisory_required_bytes": required, "minimum_capacity_available": enough,
                    "error_category": error, "starts_session": False}
                if current != last_free or observations == 1 or enough:
                    print("::notice title=Session capacity watch::" + json.dumps(result["capacity_watch"], sort_keys=True), flush=True)
                last_free = current
                if enough or time.monotonic() >= end:
                    break
                time.sleep(min(120, max(0, end - time.monotonic())))
        result["snapshot_restore_verified"] = False
        result["large_snapshot_upload_verified"] = False
    print("::notice title=Session persistence diagnostic::" + json.dumps(result, sort_keys=True))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
        summary.write("## Session storage diagnostic\n```json\n" + json.dumps(result, indent=2) + "\n```\n")
    capacity_ok = not watch_seconds or result.get("capacity_watch", {}).get("minimum_capacity_available", False)
    return 0 if capacity_ok and result["upload_probe"]["ok"] and result.get("probe_cleanup", {}).get("ok") else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        # ConfigParser/JSON exceptions can quote credential-bearing config
        # fragments. Publish the type only, never their original message/body.
        print("::error title=Session storage diagnostic::" + json.dumps({
            "ok": False, "error_category": type(exc).__name__,
            "detail": "storage diagnostic unavailable; credential/provider details withheld"}))
        raise SystemExit(1)
