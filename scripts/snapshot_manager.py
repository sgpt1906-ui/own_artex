#!/usr/bin/env python3
"""Encrypted Google Drive snapshot & fail-safe restore manager for own_artex.

Stores ONLY encrypted, checksum-verified state snapshots in a private Google Drive
folder via rclone + age. Never prints secrets or stores decryption keys alongside
backups.
"""
from __future__ import annotations

import argparse
import configparser
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
LOCK_FILE = Path("/tmp/own_artex_snapshot.lock")

# Hermes uses HERMES_HOME=/app/data/hermes. Keep that mutable state under data/
# so it is included in the encrypted state bundle. Hermes runs as root in the
# shared ARTEX container, so snapshot restore preserves root:root ownership while
# retaining strict 0700/0600 modes. ARTEX task commands remain isolated in the
# separate unprivileged runner. The age identity and rclone config remain outside
# these roots; only the age-encrypted bundle is uploaded to Drive.
STATE_ARCHIVE_ROOTS = ("data", "keys", "skills")
HERMES_STATE_REL = Path("data/hermes")
HERMES_DB_NAME = "state.db"
HERMES_UID = 0
HERMES_GID = 0
HERMES_PRIVATE_DIR_MODE = 0o700
HERMES_PRIVATE_FILE_MODE = 0o600
HERMES_DB_SIDECARS = ("-wal", "-shm", "-journal")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, cwd: Path | None = None, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        check=check,
        text=True,
        capture_output=capture,
    )


def maybe_sudo() -> list[str]:
    if os.geteuid() == 0:
        return []
    if shutil.which("sudo"):
        res = subprocess.run(["sudo", "-n", "true"], capture_output=True)
        if res.returncode == 0:
            return ["sudo", "-n"]
    return []


def verify_safe_tar(archive: Path) -> None:
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError(f"Unsafe tar member path rejected: {name!r}")
            if member.issym() or member.islnk():
                link = member.linkname
                if link.startswith("/") or ".." in Path(link).parts:
                    raise RuntimeError(f"Unsafe tar symlink target rejected: {name!r} -> {link!r}")


def rclone_base(rclone_cfg: Path) -> list[str]:
    return ["rclone", "--config", str(rclone_cfg)]


def remote_path(remote_dir: str, rel: str = "") -> str:
    base = remote_dir.rstrip("/")
    return f"{base}/{rel.lstrip('/')}" if rel else base


def resolve_remote_dir(rclone_cfg: Path, remote_dir: str) -> str:
    if ":" not in remote_dir or not rclone_cfg.exists():
        return remote_dir
    remote_name, suffix = remote_dir.split(":", 1)
    raw = rclone_cfg.read_text(encoding="utf-8-sig", errors="replace")
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read_string(raw)
    except Exception as exc:
        raise RuntimeError(f"ARTEX_DRIVE_RCLONE_CONFIG is not valid INI format: {exc}") from None
    sections = cp.sections()
    if remote_name in sections:
        return remote_dir
    if remote_name == "gdrive":
        drive_remotes = [s for s in sections if cp.get(s, "type", fallback="").strip() == "drive"]
        if len(drive_remotes) == 1:
            resolved = f"{drive_remotes[0]}:{suffix}"
            print(f"Notice: remote 'gdrive' not in rclone.conf; using '{drive_remotes[0]}'")
            return resolved
        raise RuntimeError(
            f"Remote 'gdrive' not found in rclone.conf (found: {sections or ['none']}). "
            "Set GitHub Variable ARTEX_DRIVE_REMOTE=<your_remote_name>:own_artex_state or rename the remote to [gdrive]."
        )
    raise RuntimeError(f"Remote {remote_name!r} not found in rclone.conf (found: {sections or ['none']}).")


def normalize_age_recipient(raw: str) -> str:
    m = re.search(r"\b(age1[0-9a-z]{20,})\b", raw.strip())
    if not m:
        raise RuntimeError("ARTEX_SNAPSHOT_AGE_RECIPIENT must contain a valid age1... public key")
    return m.group(1)


def rclone_exists(rclone_cfg: Path, target: str) -> bool:
    res = subprocess.run(
        [*rclone_base(rclone_cfg), "lsjson", target],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return False
    try:
        items = json.loads(res.stdout or "[]")
        return len(items) > 0
    except json.JSONDecodeError:
        return False


def rclone_stat(rclone_cfg: Path, target: str) -> dict | None:
    res = subprocess.run(
        [*rclone_base(rclone_cfg), "lsjson", target],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return None
    try:
        items = json.loads(res.stdout or "[]")
        return items[0] if items else None
    except json.JSONDecodeError:
        return None


def dump_postgres(compose_file: str, pg_user: str, pg_db: str, out_dump: Path) -> str:
    ver_res = run(
        ["docker", "compose", "-f", compose_file, "exec", "-T", "postgres", "psql", "-U", pg_user, "-d", pg_db, "-tAc", "SHOW server_version;"],
        cwd=ROOT,
        capture=True,
    )
    pg_version = (ver_res.stdout or "").strip()
    with out_dump.open("wb") as f:
        proc = subprocess.run(
            ["docker", "compose", "-f", compose_file, "exec", "-T", "postgres", "pg_dump", "-U", pg_user, "-Fc", "--no-owner", "--no-privileges", pg_db],
            cwd=str(ROOT),
            stdout=f,
            stderr=subprocess.PIPE,
        )
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", errors="replace")
            raise RuntimeError(f"pg_dump failed (code={proc.returncode}): {err}")
    if out_dump.stat().st_size == 0:
        raise RuntimeError("pg_dump produced an empty file")
    return pg_version


def hermes_state_dir() -> Path | None:
    data_dir = ROOT / "data"
    try:
        data_info = data_dir.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(data_info.st_mode) or not stat.S_ISDIR(data_info.st_mode):
        raise RuntimeError(f"Hermes state parent must be a real data directory: {data_dir}")

    state_dir = ROOT / HERMES_STATE_REL
    try:
        state_info = state_dir.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(state_info.st_mode) or not stat.S_ISDIR(state_info.st_mode):
        raise RuntimeError(f"Hermes state path must be a real directory: {state_dir}")
    return state_dir


def archive_state_dirs(out_tar: Path, *, allow_live_changes: bool) -> None:
    dirs = []
    for name in STATE_ARCHIVE_ROOTS:
        p = ROOT / name
        p.mkdir(parents=True, exist_ok=True)
        dirs.append(name)

    state_dir = hermes_state_dir()
    with tempfile.TemporaryDirectory(prefix="artex-hermes-db-", dir=out_tar.parent) as backup_dir:
        backup_path = Path(backup_dir) / "hermes-state.db"
        has_db_backup = False
        if state_dir is not None:
            helper = ROOT / "scripts/backup_hermes_sqlite.py"
            backup_cmd = [*maybe_sudo(), sys.executable, str(helper), "--optional",
                          str(state_dir / HERMES_DB_NAME), str(backup_path)]
            backup = subprocess.run(backup_cmd, capture_output=True, text=True)
            if backup.returncode != 0:
                detail = (backup.stderr or backup.stdout or "online backup failed").strip()
                raise RuntimeError(f"Hermes SQLite backup failed (code={backup.returncode}): {detail}")
            has_db_backup = backup_path.is_file()

        cmd = [*maybe_sudo(), "tar", "-czf", str(out_tar)]
        if allow_live_changes:
            cmd.append("--warning=no-file-changed")
        # Never archive a live SQLite WAL/SHM alongside the database. The backup
        # API below supplies one self-contained state.db at the same archive path.
        for suffix in ("", *HERMES_DB_SIDECARS):
            cmd.append(f"--exclude={HERMES_STATE_REL.as_posix()}/{HERMES_DB_NAME}{suffix}")
        cmd.extend(["-C", str(ROOT), *dirs])
        if has_db_backup:
            cmd.extend([
                "--transform=s|^hermes-state.db$|data/hermes/state.db|",
                "-C", backup_dir, backup_path.name,
            ])
        res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)

    # tar returns 1 when files changed while reading during a live periodic checkpoint.
    if res.returncode == 0 or (allow_live_changes and res.returncode == 1):
        if maybe_sudo():
            run([*maybe_sudo(), "chown", f"{os.getuid()}:{os.getgid()}", str(out_tar)])
        return
    raise RuntimeError(f"tar state archive failed (code={res.returncode}): {res.stderr.strip()}")


def verify_hermes_archive(files_tar: Path, scratch_dir: Path) -> bool:
    """Validate Hermes archive ownership/modes and a self-contained SQLite DB.

    Returns False for pre-Hermes snapshots. A snapshot that contains Hermes state
    must restore to root:root without granting group/other access.
    """
    root_name = HERMES_STATE_REL.as_posix()
    db_name = f"{root_name}/{HERMES_DB_NAME}"
    sidecar_names = {db_name + suffix for suffix in HERMES_DB_SIDECARS}
    db_copy = scratch_dir / "hermes-state-verify.db"
    with tarfile.open(files_tar, "r:*") as tf:
        members = tf.getmembers()
        selected: dict[str, tarfile.TarInfo] = {}
        for member in members:
            name = member.name.removeprefix("./").rstrip("/")
            if name == root_name or name.startswith(root_name + "/"):
                if name in selected:
                    raise RuntimeError(f"Duplicate Hermes archive member rejected: {name}")
                selected[name] = member

        if not selected:
            return False
        root_member = selected.get(root_name)
        if root_member is None or not root_member.isdir():
            raise RuntimeError("Hermes archive must contain its state root directory")
        for name, member in selected.items():
            if member.uid != HERMES_UID or member.gid != HERMES_GID:
                raise RuntimeError(f"Hermes archive owner mismatch for {name}")
            if member.issym() or member.islnk() or not (member.isdir() or member.isfile()):
                raise RuntimeError(f"Unsupported file type in Hermes archive: {name}")
            expected_mode = HERMES_PRIVATE_DIR_MODE if member.isdir() else HERMES_PRIVATE_FILE_MODE
            if member.mode != expected_mode:
                raise RuntimeError(f"Hermes archive permissions mismatch for {name}")
            if name in sidecar_names:
                raise RuntimeError(f"Live SQLite sidecar must not be archived: {name}")

        db_member = selected.get(db_name)
        if db_member is None:
            return True
        if not db_member.isfile():
            raise RuntimeError("Hermes state.db archive member must be a regular file")
        source = tf.extractfile(db_member)
        if source is None:
            raise RuntimeError("Hermes state.db archive member is unreadable")
        try:
            with db_copy.open("wb") as output:
                shutil.copyfileobj(source, output)
        finally:
            source.close()

    try:
        uri = db_copy.resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=15.0)
        try:
            result = connection.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                raise RuntimeError("Hermes SQLite archive failed integrity_check")
        finally:
            connection.close()
    except sqlite3.DatabaseError as exc:
        raise RuntimeError("Hermes SQLite archive is not a valid database") from exc
    finally:
        db_copy.unlink(missing_ok=True)
    return True


def save_snapshot(args: argparse.Namespace) -> int:
    rclone_cfg = Path(args.rclone_config)
    remote_dir = args.remote_dir
    compose_file = args.compose_file
    recipient = normalize_age_recipient(args.age_recipient)

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_FILE.open("w") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)

        with tempfile.TemporaryDirectory(prefix="artex-snap-") as tmp:
            os.chmod(tmp, 0o700)
            tmp_dir = Path(tmp)
            snap_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            if args.run_id:
                snap_id = f"{snap_id}-{args.run_id}"

            db_dump = tmp_dir / "db.dump"
            files_tar = tmp_dir / "files.tar.gz"
            manifest_path = tmp_dir / "manifest.json"
            bundle_tar = tmp_dir / "bundle.tar"
            encrypted_path = tmp_dir / f"artex-state-{snap_id}.tar.age"
            sha_path = tmp_dir / f"artex-state-{snap_id}.tar.age.sha256"
            latest_path = tmp_dir / "latest.json"

            pg_version = dump_postgres(compose_file, args.pg_user, args.pg_db, db_dump)
            archive_state_dirs(files_tar, allow_live_changes=(args.kind == "periodic"))
            verify_hermes_archive(files_tar, tmp_dir)
            # Broker-only state is deliberately outside data/ (the application
            # mount). Snapshot a consistent SQLite copy, never runtime secrets.
            broker_checkpoint = tmp_dir / "lab-broker.db"
            run([*maybe_sudo(), sys.executable, str(ROOT / "scripts/lab/ledger.py"),
                 "backup", "--directory", str(ROOT / ".lab-runtime-state"),
                 "--file", str(broker_checkpoint)])

            manifest = {
                "format_version": 1,
                "snapshot_id": snap_id,
                "kind": args.kind,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "pg_version": pg_version,
                "image_ref": os.environ.get("ARTEX_IMAGE_REF", ""),
                "repo_sha": os.environ.get("GITHUB_SHA", ""),
                "files": {
                    "db.dump": {"sha256": sha256_file(db_dump), "size": db_dump.stat().st_size},
                    "files.tar.gz": {"sha256": sha256_file(files_tar), "size": files_tar.stat().st_size},
                },
            }
            if broker_checkpoint.exists():
                manifest['files']['lab-broker.db'] = {
                    'sha256':sha256_file(broker_checkpoint), 'size':broker_checkpoint.stat().st_size}
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

            with tarfile.open(bundle_tar, "w") as tf:
                tf.add(manifest_path, arcname="manifest.json")
                tf.add(db_dump, arcname="db.dump")
                tf.add(files_tar, arcname="files.tar.gz")
                if broker_checkpoint.exists():
                    tf.add(broker_checkpoint, arcname="lab-broker.db")

            run(["age", "-r", recipient, "-o", str(encrypted_path), str(bundle_tar)])
            enc_sha = sha256_file(encrypted_path)
            enc_size = encrypted_path.stat().st_size
            sha_path.write_text(f"{enc_sha}  {encrypted_path.name}\n")

            snaps_remote = remote_path(remote_dir, "snapshots")
            run([*rclone_base(rclone_cfg), "mkdir", snaps_remote])
            run([*rclone_base(rclone_cfg), "copyto", str(encrypted_path), f"{snaps_remote}/{encrypted_path.name}"])
            run([*rclone_base(rclone_cfg), "copyto", str(sha_path), f"{snaps_remote}/{sha_path.name}"])

            stat = rclone_stat(rclone_cfg, f"{snaps_remote}/{encrypted_path.name}")
            if not stat or int(stat.get("Size", -1)) != enc_size:
                raise RuntimeError("Uploaded snapshot verification failed on remote Drive")

            latest_doc = {
                "format_version": 1,
                "snapshot_id": snap_id,
                "filename": encrypted_path.name,
                "sha256": enc_sha,
                "size": enc_size,
                "kind": args.kind,
                "created_at": manifest["created_at"],
            }
            latest_path.write_text(json.dumps(latest_doc, indent=2) + "\n")
            run([*rclone_base(rclone_cfg), "copyto", str(latest_path), remote_path(remote_dir, "latest.json")])

            prune_snapshots(rclone_cfg, snaps_remote, keep=args.keep, active_filename=encrypted_path.name)
            print(f"SAVED {snap_id} ({args.kind}, {enc_size} bytes)")
    return 0


def prune_snapshots(rclone_cfg: Path, snaps_remote: str, *, keep: int, active_filename: str) -> None:
    if keep <= 0:
        return
    res = run([*rclone_base(rclone_cfg), "lsjson", snaps_remote], capture=True)
    items = json.loads(res.stdout or "[]")
    archives = sorted(
        [i for i in items if not i.get("IsDir") and i["Name"].startswith("artex-state-") and i["Name"].endswith(".tar.age")],
        key=lambda i: i["Name"],
        reverse=True,
    )
    for old in archives[keep:]:
        name = old["Name"]
        if name == active_filename:
            continue
        subprocess.run([*rclone_base(rclone_cfg), "deletefile", f"{snaps_remote}/{name}"], check=False)
        subprocess.run([*rclone_base(rclone_cfg), "deletefile", f"{snaps_remote}/{name}.sha256"], check=False)


def restore_snapshot(args: argparse.Namespace) -> int:
    rclone_cfg = Path(args.rclone_config)
    remote_dir = args.remote_dir
    compose_file = args.compose_file
    identity_file = Path(args.age_identity)
    latest_remote = remote_path(remote_dir, "latest.json")

    if not rclone_exists(rclone_cfg, latest_remote):
        if args.confirm_fresh_install:
            print("FRESH_INSTALL (no latest.json in Drive and confirm_fresh_install=true)")
            return 0
        raise RuntimeError(
            f"No snapshot pointer at {latest_remote} and confirm_fresh_install is false; "
            "refusing to silently initialize an empty instance"
        )

    with tempfile.TemporaryDirectory(prefix="artex-restore-") as tmp:
        os.chmod(tmp, 0o700)
        tmp_dir = Path(tmp)
        latest_local = tmp_dir / "latest.json"
        run([*rclone_base(rclone_cfg), "copyto", latest_remote, str(latest_local)])
        latest = json.loads(latest_local.read_text())
        filename = latest["filename"]
        expected_sha = latest["sha256"]
        if "/" in filename or ".." in filename:
            raise RuntimeError(f"Unsafe snapshot filename in latest.json: {filename!r}")

        enc_local = tmp_dir / filename
        bundle_tar = tmp_dir / "bundle.tar"
        run([*rclone_base(rclone_cfg), "copyto", remote_path(remote_dir, f"snapshots/{filename}"), str(enc_local)])

        actual_sha = sha256_file(enc_local)
        if actual_sha != expected_sha:
            raise RuntimeError(f"Encrypted snapshot SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")

        run(["age", "-d", "-i", str(identity_file), "-o", str(bundle_tar), str(enc_local)])
        verify_safe_tar(bundle_tar)
        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(mode=0o700)
        with tarfile.open(bundle_tar, "r:*") as tf:
            tf.extractall(extract_dir)

        manifest = json.loads((extract_dir / "manifest.json").read_text())
        allowed_files = {'db.dump', 'files.tar.gz', 'lab-broker.db'}
        if not {'db.dump', 'files.tar.gz'} <= set(manifest['files']) <= allowed_files:
            raise RuntimeError('Unexpected snapshot manifest files')
        for fname, meta in manifest["files"].items():
            fpath = extract_dir / fname
            if not fpath.is_file():
                raise RuntimeError(f"Missing {fname} in decrypted snapshot")
            got = sha256_file(fpath)
            if got != meta["sha256"]:
                raise RuntimeError(f"Inner file {fname} SHA-256 mismatch")

        files_tar = extract_dir / "files.tar.gz"
        verify_safe_tar(files_tar)
        has_hermes_state = verify_hermes_archive(files_tar, tmp_dir)
        if has_hermes_state and os.geteuid() != 0 and not maybe_sudo():
            raise RuntimeError("restoring Hermes state requires root so numeric UID/GID ownership is preserved")

        # Ensure postgres is up and clean, while artex is NOT running yet.
        with (extract_dir / "db.dump").open("rb") as f:
            proc = subprocess.run(
                [
                    "docker", "compose", "-f", compose_file, "exec", "-T", "postgres",
                    "pg_restore", "-U", args.pg_user, "-d", args.pg_db,
                    "--clean", "--if-exists", "--no-owner", "--no-privileges",
                ],
                cwd=str(ROOT),
                stdin=f,
                stderr=subprocess.PIPE,
            )
            if proc.returncode != 0:
                err = (proc.stderr or b"").decode("utf-8", errors="replace")
                raise RuntimeError(f"pg_restore failed (code={proc.returncode}): {err}")

        run([*maybe_sudo(), "rm", "-rf", str(ROOT / "data"), str(ROOT / "keys"), str(ROOT / "skills")])
        run([*maybe_sudo(), "tar", "--numeric-owner", "-xzf", str(files_tar), "-C", str(ROOT)])
        if (ROOT / "keys").exists():
            run([*maybe_sudo(), "chmod", "700", str(ROOT / "keys")])
            for k in (ROOT / "keys").glob("*.key"):
                run([*maybe_sudo(), "chmod", "600", str(k)])

        # No credential directory is included. Old snapshots legitimately lack
        # the optional broker ledger; never merge stale host state into them.
        run([*maybe_sudo(), "rm", "-rf", str(ROOT / ".lab-runtime-state")])
        if 'lab-broker.db' in manifest['files']:
            run([*maybe_sudo(), sys.executable, str(ROOT / "scripts/lab/ledger.py"),
                 "restore", "--directory", str(ROOT / ".lab-runtime-state"),
                 "--file", str(extract_dir / "lab-broker.db")])

        print(f"RESTORED {latest['snapshot_id']}")
    return 0


def control_cmd(args: argparse.Namespace) -> int:
    rclone_cfg = Path(args.rclone_config)
    marker = remote_path(args.remote_dir, "control/stop-requested.json")
    if args.action == "request-stop":
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "stop-requested.json"
            payload = {"requested_at": datetime.now(timezone.utc).isoformat()}
            if getattr(args, "reason", ""):
                payload["reason"] = args.reason
            p.write_text(json.dumps(payload) + "\n")
            run([*rclone_base(rclone_cfg), "mkdir", remote_path(args.remote_dir, "control")])
            run([*rclone_base(rclone_cfg), "copyto", str(p), marker])
        print("STOP_REQUESTED")
        return 0
    if args.action == "check-stop":
        return 0 if rclone_exists(rclone_cfg, marker) else 1
    if args.action == "check-remote":
        remote_root = args.remote_dir.split(":", 1)[0] + ":"
        res = subprocess.run(
            [*rclone_base(rclone_cfg), "lsd", remote_root],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip().splitlines()
            tail = " | ".join(err[-3:]) if err else f"exit {res.returncode}"
            raise RuntimeError(f"rclone failed to access {remote_root}: {tail}")
        print(f"REMOTE_OK ({remote_root})")
        return 0
    if args.action == "save-url":
        if not args.file:
            raise RuntimeError("--file is required for control save-url")
        run([*rclone_base(rclone_cfg), "mkdir", args.remote_dir])
        run([*rclone_base(rclone_cfg), "copyto", args.file, remote_path(args.remote_dir, "current-url.txt")])
        print("URL_SAVED")
        return 0
    if args.action == "clear-stop":
        subprocess.run([*rclone_base(rclone_cfg), "deletefile", marker], check=False)
        print("STOP_CLEARED")
        return 0
    raise RuntimeError(f"Unknown control action: {args.action}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="ARTEX encrypted Google Drive state manager")
    sub = p.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--rclone-config", required=True)
    common.add_argument("--remote-dir", "--remote", dest="remote_dir", required=True)
    common.add_argument("--compose-file", default="docker-compose.deploy.yml")
    common.add_argument("--work-dir", default=None)
    common.add_argument("--pg-user", default=os.environ.get("POSTGRES_USER", "artex"))
    common.add_argument("--pg-db", default=os.environ.get("POSTGRES_DB", "artex"))

    sp_save = sub.add_parser("save", parents=[common])
    sp_save.add_argument("--kind", choices=["periodic", "final"], required=True)
    sp_save.add_argument("--age-recipient", required=True)
    sp_save.add_argument("--keep", "--retention", dest="keep", type=int, default=12)
    sp_save.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))

    sp_restore = sub.add_parser("restore", parents=[common])
    sp_restore.add_argument("--age-identity", "--age-identity-file", dest="age_identity", required=True)
    sp_restore.add_argument("--confirm-fresh-install", action="store_true")

    sp_ctrl = sub.add_parser("control", parents=[common])
    sp_ctrl.add_argument("action", choices=["request-stop", "check-stop", "clear-stop", "check-remote", "save-url"])
    sp_ctrl.add_argument("--reason", default="")
    sp_ctrl.add_argument("--file", default="")

    return p


def main() -> int:
    global ROOT, LOCK_FILE
    parser = build_parser()
    args = parser.parse_args()
    if args.work_dir:
        ROOT = Path(args.work_dir).resolve()
        LOCK_FILE = Path(os.environ.get("ARTEX_SNAPSHOT_LOCK", str(ROOT / ".snapshot.lock")))
    args.remote_dir = resolve_remote_dir(Path(args.rclone_config), args.remote_dir)
    if args.cmd == "save":
        return save_snapshot(args)
    if args.cmd == "restore":
        return restore_snapshot(args)
    if args.cmd == "control":
        return control_cmd(args)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        msg = str(exc).replace("\n", " | ").strip()
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::error title=snapshot_manager::{msg}", file=sys.stderr)
        print(f"ERROR: {msg}", file=sys.stderr)
        raise SystemExit(1)
