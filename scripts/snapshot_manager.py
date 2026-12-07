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
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
LOCK_FILE = Path("/tmp/own_artex_snapshot.lock")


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
    # Real task-local package trees include ../ relative links (npm .bin),
    # which are safe only when their lexical target stays in the same task.
    # Never follow links while checking; inspect the complete member set first.
    def safe_name(name):
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or not path.parts:
            raise RuntimeError("Unsafe tar member path rejected")
        return str(path)

    def scope(name):
        parts = PurePosixPath(name).parts
        if len(parts) >= 3 and parts[:2] == ("data", "tasks"):
            return parts[:3]
        if len(parts) >= 2 and parts[0] == "skills":
            return parts[:2]
        return parts[:1]

    with tarfile.open(archive, "r:*") as tf:
        members = {}
        for member in tf:
            name = safe_name(member.name)
            if name in members:
                raise RuntimeError("Duplicate tar member path rejected")
            if not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise RuntimeError("Special tar member rejected")
            members[name] = member
            if len(members) > 200000:
                raise RuntimeError("Snapshot tar member budget exceeded")
        for name, member in members.items():
            for parent in PurePosixPath(name).parents:
                parent_member = members.get(str(parent))
                if parent_member is not None and not parent_member.isdir():
                    raise RuntimeError("Tar member beneath a non-directory/link rejected")
            if member.issym() or member.islnk():
                if not member.linkname or PurePosixPath(member.linkname).is_absolute():
                    raise RuntimeError("Unsafe absolute/empty tar link rejected")
                target = (posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
                          if member.issym() else safe_name(member.linkname))
                if target == ".." or target.startswith("../") or scope(name) != scope(target):
                    raise RuntimeError("Tar link left its task/skill/archive-root boundary")
                # A safe lexical target must not traverse another archive link;
                # otherwise a second link could pivot its resolution elsewhere.
                for parent in (PurePosixPath(target), *PurePosixPath(target).parents):
                    target_member = members.get(str(parent))
                    if target_member is not None and (target_member.issym() or target_member.islnk()):
                        raise RuntimeError("Tar link chain/pivot rejected")
                if member.islnk():
                    target_member = members.get(target)
                    if target_member is None or not target_member.isfile():
                        raise RuntimeError("Tar hard link must name an archived regular file")


def extract_verified_bundle(archive: Path, destination: Path) -> None:
    # Bundle extraction starts in a new directory; the nested task archive is
    # separately validated before the existing filesystem restore step.
    verify_safe_tar(archive)
    if destination.is_symlink() or not destination.is_dir() or any(destination.iterdir()):
        raise RuntimeError("empty non-symlink bundle destination required")
    with tarfile.open(archive, "r:*") as tf:
        if hasattr(tarfile, "data_filter"):
            tf.extractall(destination, filter="data")
        else:
            # Older Python lacks extraction filters. The validator above rejects
            # links/pivots/escapes/special files; strip ownership/set-id metadata
            # explicitly rather than invoking an unsupported keyword argument.
            members = tf.getmembers()
            for member in members:
                member.mode &= 0o777
                member.uid, member.gid = os.getuid(), os.getgid()
                member.uname = member.gname = ""
            tf.extractall(destination, members=members)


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


def archive_state_dirs(out_tar: Path, *, allow_live_changes: bool) -> None:
    dirs = []
    for name in ("data", "keys", "skills"):
        p = ROOT / name
        p.mkdir(parents=True, exist_ok=True)
        dirs.append(name)

    cmd = [*maybe_sudo(), "tar", "-czf", str(out_tar)]
    if allow_live_changes:
        cmd.append("--warning=no-file-changed")
    cmd.extend(dirs)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    # tar returns 1 when files changed while reading during live periodic checkpoint.
    if res.returncode == 0 or (allow_live_changes and res.returncode == 1):
        if maybe_sudo():
            run([*maybe_sudo(), "chown", f"{os.getuid()}:{os.getgid()}", str(out_tar)])
        return
    raise RuntimeError(f"tar state archive failed (code={res.returncode}): {res.stderr.strip()}")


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

            # Keep only ciphertext outside TemporaryDirectory before any network
            # upload. A failed Drive transfer must not erase the last snapshot.
            # No automatic alternate cloud/artifact upload: that changes the
            # owner's storage/trust boundary. Hosted runner disposal still loses
            # this local recovery copy unless the owner retrieves it beforehand.
            recovery = Path(os.environ.get("ARTEX_SNAPSHOT_RECOVERY_DIR", "/tmp/artex-snapshot-recovery"))
            recovery.mkdir(mode=0o700, parents=True, exist_ok=True)
            recovery_info = recovery.lstat()
            if (not recovery.is_dir() or recovery.is_symlink()
                    or recovery_info.st_uid != os.getuid() or recovery_info.st_mode & 0o077):
                raise RuntimeError("Recovery directory must be private and owned by the snapshot process")
            for source in (encrypted_path, sha_path):
                destination = recovery / source.name
                with source.open("rb") as reader, destination.open("xb") as writer:
                    os.chmod(destination, 0o600)
                    shutil.copyfileobj(reader, writer)
                    writer.flush()
                    os.fsync(writer.fileno())
            print(f"LOCAL_ENCRYPTED_RECOVERY {encrypted_path.name}; not a durable remote-save receipt")

            check_storage_capacity(rclone_cfg, remote_dir, enc_size, reserve_snapshots=1)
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

            prune_snapshots(rclone_cfg, snaps_remote, keep=args.keep, active_filename=encrypted_path.name,
                            permanent_delete=args.permanent_retention)
            # Only a fully published remote snapshot permits local ciphertext
            # cleanup. Retain failed attempts; never treat them as latest.json.
            for source in (encrypted_path, sha_path):
                (recovery / source.name).unlink(missing_ok=True)
            print(f"SAVED {snap_id} ({args.kind}, {enc_size} bytes)")
    return 0


def prune_snapshots(rclone_cfg: Path, snaps_remote: str, *, keep: int, active_filename: str,
                    permanent_delete: bool = False) -> None:
    if keep <= 0:
        return
    res = run([*rclone_base(rclone_cfg), "lsjson", snaps_remote], capture=True)
    items = json.loads(res.stdout or "[]")
    archives = sorted(
        [i for i in items if not i.get("IsDir") and re.fullmatch(
            r"artex-state-[0-9]{8}T[0-9]{6}Z(?:-[0-9]+)?\.tar\.age", i.get("Name", ""))],
        key=lambda i: i["Name"],
        reverse=True,
    )
    for old in archives[keep:]:
        name = old["Name"]
        if name == active_filename:
            continue
        # Permanent removal is an explicit owner opt-in and applies only to
        # expired, strictly named application snapshots. Never empty Drive trash.
        options = ["--drive-use-trash=false"] if permanent_delete else []
        removed = subprocess.run([*rclone_base(rclone_cfg), *options, "deletefile", f"{snaps_remote}/{name}"],
                                 capture_output=True, text=True, check=False)
        if removed.returncode:
            print("WARNING: expired snapshot retention failed; latest published snapshot remains unchanged")
            continue
        checksum = subprocess.run([*rclone_base(rclone_cfg), *options, "deletefile", f"{snaps_remote}/{name}.sha256"],
                                  capture_output=True, text=True, check=False)
        if checksum.returncode:
            print("WARNING: expired snapshot checksum cleanup failed")
    print("RETENTION_MODE " + ("owner-opted-in-permanent" if permanent_delete else "trash-may-still-consume-quota"))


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
        extract_verified_bundle(bundle_tar, extract_dir)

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
        run([*maybe_sudo(), "tar", "-xzf", str(files_tar), "-C", str(ROOT)])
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


def check_storage_capacity(rclone_cfg: Path, remote_dir: str, snapshot_size: int | None = None,
                           reserve_snapshots: int = 2) -> dict:
    """Fail before a session/upload when known Drive capacity is insufficient.

    This check never prunes, empties trash or treats a tiny probe as proof that a
    large snapshot fits. Reserve two main snapshots plus headroom; analysis state
    needs additional capacity and future growth still cannot be guaranteed.
    """
    remote_name = remote_dir.split(":", 1)[0] + ":"
    quota = subprocess.run([*rclone_base(rclone_cfg), "about", remote_name, "--json"],
                           capture_output=True, text=True, timeout=90)
    if quota.returncode:
        raise RuntimeError("Drive quota check failed; session not safe to start (run storage diagnostic)")
    data = json.loads(quota.stdout)
    free = data.get("free")
    if type(free) is not int or free < 0:
        raise RuntimeError("Drive free capacity unavailable; cannot attest checkpoint headroom")
    if snapshot_size is None:
        pointer = subprocess.run([*rclone_base(rclone_cfg), "cat", remote_path(remote_dir, "latest.json"),
                                  "--head", "65536"], capture_output=True, text=True, timeout=90)
        if pointer.returncode == 0:
            latest = json.loads(pointer.stdout)
            snapshot_size = latest.get("size")
            if type(snapshot_size) is not int or snapshot_size <= 0:
                raise RuntimeError("Latest snapshot size missing/invalid; capacity cannot be estimated")
        else:
            # A missing pointer may be a first installation, but an existing
            # unreadable pointer must never silently become a fresh install.
            entries = subprocess.run([*rclone_base(rclone_cfg), "lsjson", remote_dir,
                                      "--files-only", "--include", "latest.json"],
                                     capture_output=True, text=True, timeout=90)
            if entries.returncode or json.loads(entries.stdout or "[]"):
                raise RuntimeError("Latest snapshot metadata unreadable; capacity cannot be estimated")
            snapshot_size = 256 * 1024 * 1024
    if reserve_snapshots not in (1, 2):
        raise RuntimeError("one or two snapshot reserve required")
    required = reserve_snapshots * snapshot_size + 64 * 1024 * 1024
    result = {"free_bytes": free, "required_bytes": required,
              "main_snapshot_estimate_bytes": snapshot_size, "reserve_snapshots": reserve_snapshots,
              "additional_analysis_capacity_reserved": False}
    print("STORAGE_CAPACITY " + json.dumps(result, sort_keys=True))
    if free < required:
        raise RuntimeError("Insufficient Drive capacity for checkpoint/final-save headroom; "
                           "free storage or provision another approved remote before starting. "
                           "Trashed files still consume quota; nothing was deleted automatically.")
    return result


def control_cmd(args: argparse.Namespace) -> int:
    rclone_cfg = Path(args.rclone_config)
    marker = remote_path(args.remote_dir, "control/stop-requested.json")
    if args.action == "check-storage":
        check_storage_capacity(rclone_cfg, args.remote_dir)
        return 0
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
    sp_save.add_argument("--permanent-retention", action="store_true",
                         default=os.environ.get("ARTEX_SNAPSHOT_PERMANENT_RETENTION", "false").lower() == "true",
                         help="Owner opt-in: permanently delete expired strictly named ARTEX snapshots beyond retention, never the active snapshot or whole trash")

    sp_restore = sub.add_parser("restore", parents=[common])
    sp_restore.add_argument("--age-identity", "--age-identity-file", dest="age_identity", required=True)
    sp_restore.add_argument("--confirm-fresh-install", action="store_true")

    sp_ctrl = sub.add_parser("control", parents=[common])
    sp_ctrl.add_argument("action", choices=["request-stop", "check-stop", "clear-stop", "check-remote", "check-storage", "save-url"])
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
