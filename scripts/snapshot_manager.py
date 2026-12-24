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
import signal
import subprocess
import sys
import tarfile
import tempfile
import time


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


ALLOWED_ABS_SYMLINK_PREFIXES = ("/opt/hermes/", "/app/data/", "/app/keys/", "/app/skills/")


def _allowed_abs_symlink_target(link: str) -> bool:
    return any(link.startswith(p) for p in ALLOWED_ABS_SYMLINK_PREFIXES)


def verify_safe_tar(archive: Path) -> None:
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            if name.startswith("/") or ".." in Path(name).parts:
                raise RuntimeError(f"Unsafe tar member path rejected: {name!r}")
            if member.issym() or member.islnk():
                link = member.linkname
                if ".." in Path(link).parts:
                    raise RuntimeError(f"Unsafe tar symlink target rejected: {name!r} -> {link!r}")
                if link.startswith("/"):
                    # Hermes venvs under data/hermes/installs link to the image
                    # tool store under /opt/hermes; task input fixtures under
                    # data/tasks may symlink to /app/data/... container paths.
                    # Those prefixes are expected runtime content; reject others.
                    if not (member.issym() and _allowed_abs_symlink_target(link)):
                        raise RuntimeError(f"Unsafe tar symlink target rejected: {name!r} -> {link!r}")


def rclone_base(rclone_cfg: Path) -> list[str]:
    # Large 2GB+ encrypted snapshots are uploaded periodically; larger Drive
    # chunks reduce API request pressure and tpslimit avoids 429 throttling.
    return [
        "rclone",
        "--config", str(rclone_cfg),
        "--drive-chunk-size", "64M",
        "--tpslimit", "4",
        "--retries", "5",
        "--low-level-retries", "10",
        "--contimeout", "30s",
        "--timeout", "3m",
    ]


def rclone_minimal(rclone_cfg: Path) -> list[str]:
    """Minimal rclone invocation for control-plane markers (no 3m timeout)."""
    return [
        "rclone",
        "--config", str(rclone_cfg),
        "--contimeout", "15s",
        "--timeout", "30s",
        "--retries", "2",
        "--low-level-retries", "2",
    ]


def rclone_delete_cmd(rclone_cfg: Path, remote: str, *, trashed: bool = False) -> list[str]:
    """Permanently delete one Drive object (never move it to Trash)."""
    cmd = [*rclone_base(rclone_cfg), "--drive-use-trash=false"]
    if trashed:
        cmd.append("--drive-trashed-only")
    cmd += ["deletefile", remote]
    return cmd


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
            print(f"Notice: remote 'gdrive' not in rclone.conf; using '{drive_remotes[0]}'", file=sys.stderr)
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
    # Hermes keeps regenerable caches/virtualenvs under its home; they contain
    # internal symlinks (uv cache, venv -> /opt/hermes tool store) and are large.
    # Exclude them from snapshots; Hermes rebuilds them from the image at start.
    for excluded in (
        "data/hermes/cache",
        "data/hermes/installs",
        "data/hermes/tools",
        "data/hermes/logs",
        "data/egress-audit",
    ):
        cmd.append(f"--exclude={excluded}")
    cmd.extend(dirs)
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    # tar returns 1 when files changed while reading during live periodic checkpoint.
    if res.returncode == 0 or (allow_live_changes and res.returncode == 1):
        if maybe_sudo():
            run([*maybe_sudo(), "chown", f"{os.getuid()}:{os.getgid()}", str(out_tar)])
        return
    raise RuntimeError(f"tar state archive failed (code={res.returncode}): {res.stderr.strip()}")


def stream_bundle_to_drive(tmp_dir: Path, entries: list[str], recipient: str,
                           rclone_cfg: Path, dest: str) -> tuple[str, int]:
    """Stream tar(bundle) | age | rclone rcat without local bundle/encrypted copies.

    Keeps the exact same encrypted archive layout as the file-based path while
    avoiding two full-size copies on the runner's small disk. Returns (sha256, size).
    """
    tar_err = tmp_dir / "stream-tar.err"
    age_err = tmp_dir / "stream-age.err"
    rc_err = tmp_dir / "stream-rclone.err"
    tar_cmd = ["tar", "-C", str(tmp_dir), "-cf", "-", *entries]
    age_cmd = ["age", "-r", recipient]
    rc_cmd = [*rclone_base(rclone_cfg), "rcat", dest]
    with tar_err.open("wb") as et, age_err.open("wb") as ea, rc_err.open("wb") as er:
        p_tar = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE, stderr=et)
        p_age = subprocess.Popen(age_cmd, stdin=p_tar.stdout, stdout=subprocess.PIPE, stderr=ea)
        assert p_tar.stdout is not None and p_age.stdout is not None
        p_tar.stdout.close()
        p_rc = subprocess.Popen(rc_cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=er)
        assert p_rc.stdin is not None
        h = hashlib.sha256()
        total = 0
        try:
            while True:
                chunk = p_age.stdout.read(4 * 1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
                p_rc.stdin.write(chunk)
        finally:
            try:
                p_rc.stdin.close()
            except Exception:
                pass
            p_age.stdout.close()
        rc_tar = p_tar.wait()
        rc_age = p_age.wait()
        rc_rc = p_rc.wait()
    if rc_tar != 0:
        raise RuntimeError(f"stream tar failed (rc={rc_tar}): {tar_err.read_text(errors='replace')[-400:]}")
    if rc_age != 0:
        raise RuntimeError(f"stream age failed (rc={rc_age}): {age_err.read_text(errors='replace')[-400:]}")
    if rc_rc != 0:
        raise RuntimeError(f"stream rclone rcat failed (rc={rc_rc}): {rc_err.read_text(errors='replace')[-400:]}")
    return h.hexdigest(), total


def encrypt_direct_snapshot(tmp_dir: Path, entries: list[str], root: Path,
                            recipient: str, out_enc: Path, *, allow_live_changes: bool) -> None:
    """tar(live data + db.dump + manifest) | age -o encrypted_path.

    Never copies data/ into a staging tar and never writes a bundle.tar, so the
    runner's transient disk use is only db.dump + final encrypted file.
    """
    tar_err = tmp_dir / "direct-tar.err"
    age_err = tmp_dir / "direct-age.err"
    gz_err = tmp_dir / "direct-gzip.err"
    cmd = [*maybe_sudo(), "tar", "-cf", "-", "-C", str(tmp_dir), *entries]
    if allow_live_changes:
        cmd.append("--warning=no-file-changed")
    cmd += ["-C", str(root)]
    for excluded in (
        "data/hermes/cache",
        "data/hermes/installs",
        "data/hermes/tools",
        "data/hermes/logs",
        "data/egress-audit",
    ):
        cmd.append(f"--exclude={excluded}")
    cmd += ["data", "keys", "skills"]
    with tar_err.open("wb") as et, age_err.open("wb") as ea, gz_err.open("wb") as eg:
        p_tar = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=et)
        p_gz = subprocess.Popen(["gzip", "-1"], stdin=p_tar.stdout, stdout=subprocess.PIPE, stderr=eg)
        assert p_tar.stdout is not None
        p_tar.stdout.close()
        p_age = subprocess.Popen(["age", "-r", recipient, "-o", str(out_enc)],
                                 stdin=p_gz.stdout, stdout=subprocess.DEVNULL, stderr=ea)
        assert p_gz.stdout is not None
        p_gz.stdout.close()
        rc_age = p_age.wait()
        rc_gz = p_gz.wait()
        rc_tar = p_tar.wait()
    if rc_tar != 0 and not (allow_live_changes and rc_tar == 1):
        raise RuntimeError(f"direct tar failed (rc={rc_tar}): {tar_err.read_text(errors='replace')[-400:]}")
    if rc_gz != 0:
        raise RuntimeError(f"direct gzip failed (rc={rc_gz}): {gz_err.read_text(errors='replace')[-400:]}")
    if rc_age != 0:
        raise RuntimeError(f"direct age failed (rc={rc_age}): {age_err.read_text(errors='replace')[-400:]}")


def upload_part_with_retries(rclone_cfg: Path, local_part: Path, remote_part: str,
                             *, attempts: int = 3, per_attempt_timeout: int = 600) -> None:
    """Upload one snapshot part; retry transient Drive failures (429/5xx).

    Each attempt is bounded so a stalled rclone cannot eat the whole save
    budget, and the loop stops early when the overall deadline is near.
    """
    last = ""
    for attempt in range(1, attempts + 1):
        deadline = _hard_deadline_seconds()
        if deadline and deadline < 30:
            raise RuntimeError("snapshot deadline reached while uploading parts")
        timeout = per_attempt_timeout if not deadline else min(per_attempt_timeout, max(30, deadline - 20))
        try:
            res = subprocess.run(
                [*rclone_base(rclone_cfg), "copyto", str(local_part), remote_part],
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            last = f"timed out after {timeout}s"
            if attempt < attempts:
                time.sleep(5)
            continue
        if res.returncode == 0:
            return
        last = ((res.stderr or "") + (res.stdout or "")).strip()[-300:]
        if attempt < attempts:
            time.sleep(10 * attempt)
    raise RuntimeError(f"part upload failed ({remote_part}) after {attempts} attempts: {last}")


def upload_snapshot_multipart(rclone_cfg: Path, encrypted_path: Path, snaps_remote: str,
                              encrypted_name: str, tmp_dir: Path, *,
                              part_bytes: int = 1024 * 1024 * 1024,
                              resume: bool = True,
                              prior_parts: list[dict] | None = None) -> tuple[str, int, list[dict]]:
    """Upload encrypted snapshot in <1 GiB parts, resuming an interrupted attempt.

    Google Drive returns HTTP 429 ('Sorry... automated queries') when a single
    large object upload crosses its abuse threshold from ephemeral Action
    runners; <=2 GiB uploads consistently pass. Each part is uploaded with
    normal rclone copyto and verified later via size/sha256 in latest.json.

    Resumption is safe: a part already on Drive is reused ONLY when its size
    AND its sha256 match the part computed from the current encrypted file
    (recorded in ``prior_parts`` for this snapshot id). A reused snapshot id
    whose plaintext changed therefore re-uploads everything instead of mixing
    parts from two different archives. Nothing is deleted on failure: the next
    attempt resumes. On success/abandon the caller deletes leftover uploads.
    """
    h_total = hashlib.sha256()
    total = 0
    parts: list[dict] = []
    remote_sizes: dict[str, int] = {}
    if resume:
        try:
            st = run([*rclone_base(rclone_cfg), "lsjson", snaps_remote], capture=True)
            for it in json.loads(st.stdout or "[]"):
                if not it.get("IsDir") and str(it.get("Name", "")).startswith(encrypted_name + ".part-"):
                    remote_sizes[it["Name"]] = int(it.get("Size", -1))
        except Exception:
            remote_sizes = {}
    prior_by_name: dict[str, tuple[int, str]] = {}
    if resume and prior_parts:
        for p in prior_parts:
            if isinstance(p, dict):
                prior_by_name[str(p.get("name"))] = (int(p.get("size", -1)), str(p.get("sha256", "")))
    idx = 0
    with encrypted_path.open("rb") as fh:
        while True:
            part_path = tmp_dir / f"upload-part-{idx:04d}.bin"
            h_part = hashlib.sha256()
            written = 0
            with part_path.open("wb") as pf:
                while written < part_bytes:
                    buf = fh.read(min(4 * 1024 * 1024, part_bytes - written))
                    if not buf:
                        break
                    pf.write(buf)
                    h_part.update(buf)
                    h_total.update(buf)
                    written += len(buf)
                    total += len(buf)
            if written == 0:
                part_path.unlink(missing_ok=True)
                break
            part_name = f"{encrypted_name}.part-{idx:04d}"
            part_sha = h_part.hexdigest()
            prior = prior_by_name.get(part_name)
            remote_ok = (
                resume
                and remote_sizes.get(part_name) == written
                and (prior is None or prior == (written, part_sha))
            )
            if remote_ok:
                print(f"UPLOAD part {idx + 1} already on Drive (verified hash); skipping", flush=True)
            else:
                print(f"UPLOAD part {idx + 1} ({written} bytes)", flush=True)
                upload_part_with_retries(rclone_cfg, part_path, f"{snaps_remote}/{part_name}")
                print(f"UPLOAD part {idx + 1} done", flush=True)
            parts.append({"name": part_name, "size": written, "sha256": part_sha})
            part_path.unlink(missing_ok=True)
            idx += 1
    if not parts:
        raise RuntimeError("Encrypted snapshot is empty; refusing to publish")
    return h_total.hexdigest(), total, parts


def _published_snapshot_name(rclone_cfg: Path, remote_dir: str) -> str:
    """Filename named by the remote latest.json, or '' when unreadable."""
    try:
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "latest.json"
            res = subprocess.run(
                [*rclone_minimal(rclone_cfg), "copyto", remote_path(remote_dir, "latest.json"), str(local)],
                capture_output=True, text=True, timeout=90)
            if res.returncode == 0 and local.is_file():
                return str(json.loads(local.read_text()).get("filename", "") or "")
    except Exception:
        pass
    return ""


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
            snaps_remote = remote_path(remote_dir, "snapshots")
            # --- Resume cache (final saves only) ---
            # A failed final save leaves the fully encrypted snapshot in a
            # per-run cache dir on the runner (RUNNER_TEMP survives across
            # steps in the same job). The retry reuses those exact bytes, so
            # part uploads resume instead of re-encrypting. A snapshot id is
            # NEVER reused for different encrypted bytes: age ciphertext is
            # randomized, so re-encrypting under an old id and overwriting
            # its Drive parts splices two archives together (this destroyed
            # the Dec23 snapshot). Periodic checkpoints always encrypt fresh
            # under a new id.
            run_cache_dir = None
            cached = None
            if args.kind == "final" and args.run_id:
                cache_root = Path(os.environ.get("ARTEX_SNAPSHOT_CACHE_DIR") or (Path(os.environ.get("RUNNER_TEMP") or "/tmp") / "artex-resume-cache"))
                run_cache_dir = cache_root / str(args.run_id)
                cache_manifest = run_cache_dir / "snapshot.json"
                if cache_manifest.is_file():
                    try:
                        cand = json.loads(cache_manifest.read_text())
                        cand_file = run_cache_dir / str(cand.get("encrypted_name", ""))
                        if (cand.get("encrypted_name") and cand_file.is_file()
                                and cand_file.stat().st_size == int(cand.get("enc_size", -1))
                                and sha256_file(cand_file) == cand.get("enc_sha")):
                            cached = cand
                            print(f"RESUMING cached final snapshot {cand.get('snapshot_id')} (encrypted file verified)", flush=True)
                    except Exception as exc:
                        print(f"WARN: ignoring unusable resume cache: {exc}", flush=True)
            if cached:
                snap_id = str(cached["snapshot_id"])
            else:
                snap_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                if args.run_id:
                    snap_id = f"{snap_id}-{args.run_id}"
                else:
                    snap_id = f"{snap_id}-x{os.getpid()}"
            # Parts recorded by an interrupted upload are only trusted when
            # they belong to THIS snapshot id (same encrypted bytes).
            prior_parts = []
            pending_doc = load_pending_parts(tmp_dir, snaps_remote, rclone_cfg, args.run_id)
            if pending_doc and str(pending_doc.get("snapshot_id")) == snap_id:
                prior_parts = pending_doc.get("parts") or []
                print(f"RESUMING interrupted upload of {snap_id} ({len(prior_parts)} recorded parts)", flush=True)
            published_name = _published_snapshot_name(rclone_cfg, remote_dir)

            db_dump = tmp_dir / "db.dump"
            files_tar = tmp_dir / "files.tar.gz"
            manifest_path = tmp_dir / "manifest.json"
            bundle_tar = tmp_dir / "bundle.tar"
            stream_mode = bool(getattr(args, "stream_upload", False))
            encrypted_name = f"artex-state-{snap_id}" + (".tar.gz.age" if stream_mode else ".tar.age")
            encrypted_path = tmp_dir / encrypted_name
            sha_path = tmp_dir / f"{encrypted_name}.sha256"
            latest_path = tmp_dir / "latest.json"

            if cached and stream_mode:
                # Reuse the exact encrypted bytes from the failed attempt:
                # no new pg_dump, no re-encryption, part hashes still match.
                manifest = {"created_at": cached.get("created_at") or datetime.now(timezone.utc).isoformat()}
                encrypted_path = run_cache_dir / encrypted_name
                if published_name and published_name == encrypted_name:
                    raise RuntimeError(
                        f"refusing to overwrite published snapshot {encrypted_name} "
                        "(stale resume cache collided with the live pointer)")
                enc_sha, enc_size, parts = upload_snapshot_multipart(
                    rclone_cfg, encrypted_path, snaps_remote, encrypted_name, tmp_dir,
                    resume=bool(prior_parts), prior_parts=prior_parts)
                save_pending_parts(rclone_cfg, snaps_remote, args.run_id, {
                    "run_id": args.run_id, "snapshot_id": snap_id, "parts": parts})
                sha_path.write_text(f"{enc_sha}  {encrypted_name}\n")
                run([*rclone_base(rclone_cfg), "copyto", str(sha_path), f"{snaps_remote}/{sha_path.name}"])
            else:
                pg_version = dump_postgres(compose_file, args.pg_user, args.pg_db, db_dump)
                if not stream_mode:
                    archive_state_dirs(files_tar, allow_live_changes=(args.kind == "periodic"))
                # Broker-only state is deliberately outside data/ (the application
                # mount). Snapshot a consistent SQLite copy, never runtime secrets.
                broker_checkpoint = tmp_dir / "lab-broker.db"
                if (ROOT / "scripts/lab/ledger.py").is_file():
                    run([*maybe_sudo(), sys.executable, str(ROOT / "scripts/lab/ledger.py"),
                         "backup", "--directory", str(ROOT / ".lab-runtime-state"),
                         "--file", str(broker_checkpoint)])

                manifest = {
                    "format_version": 1,
                    "layout": "direct-v1" if stream_mode else "bundle-v1",
                    "snapshot_id": snap_id,
                    "kind": args.kind,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "pg_version": pg_version,
                    "image_ref": os.environ.get("ARTEX_IMAGE_REF", ""),
                    "repo_sha": os.environ.get("GITHUB_SHA", ""),
                    "files": {
                        "db.dump": {"sha256": sha256_file(db_dump), "size": db_dump.stat().st_size},
                    },
                }
                if not stream_mode:
                    manifest["files"]["files.tar.gz"] = {
                        "sha256": sha256_file(files_tar), "size": files_tar.stat().st_size,
                    }
                if broker_checkpoint.exists():
                    manifest['files']['lab-broker.db'] = {
                        'sha256':sha256_file(broker_checkpoint), 'size':broker_checkpoint.stat().st_size}
                manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")

                run([*rclone_base(rclone_cfg), "mkdir", snaps_remote])
                if published_name and published_name == encrypted_name:
                    raise RuntimeError(f"refusing to overwrite published snapshot {encrypted_name}")
                if stream_mode:
                    entries = ["manifest.json", "db.dump"]
                    if broker_checkpoint.exists():
                        entries.append("lab-broker.db")
                    encrypt_direct_snapshot(
                        tmp_dir, entries, ROOT, recipient, encrypted_path,
                        allow_live_changes=(args.kind == "periodic"))
                    for tmp_stage in (db_dump, broker_checkpoint):
                        try:
                            tmp_stage.unlink()
                        except FileNotFoundError:
                            pass
                    # Record which (snapshot id, part hashes) this upload belongs to
                    # BEFORE uploading any part. A later attempt for the same run
                    # only resumes when its encrypted bytes (and therefore the
                    # hashes) are identical to this set.
                    expected = expected_parts(encrypted_path, encrypted_name, 1024 * 1024 * 1024)
                    if args.kind == "final" and run_cache_dir is not None:
                        # Keep the exact encrypted bytes for a possible retry
                        # within this job (see resume cache notes above).
                        run_cache_dir.mkdir(parents=True, exist_ok=True)
                        cached_path = run_cache_dir / encrypted_name
                        shutil.move(str(encrypted_path), str(cached_path))
                        encrypted_path = cached_path
                        (run_cache_dir / "snapshot.json").write_text(json.dumps({
                            "snapshot_id": snap_id,
                            "encrypted_name": encrypted_name,
                            "enc_sha": sha256_file(encrypted_path),
                            "enc_size": encrypted_path.stat().st_size,
                            "created_at": manifest["created_at"],
                            "parts": expected,
                        }, indent=2) + "\n")
                        print(f"Encrypted snapshot cached for possible resume: {encrypted_path}", flush=True)
                    save_pending_parts(rclone_cfg, snaps_remote, args.run_id, {
                        "run_id": args.run_id, "snapshot_id": snap_id, "parts": expected,
                    })
                    enc_sha, enc_size, parts = upload_snapshot_multipart(
                        rclone_cfg, encrypted_path, snaps_remote, encrypted_name, tmp_dir,
                        resume=bool(prior_parts), prior_parts=prior_parts)
                    save_pending_parts(rclone_cfg, snaps_remote, args.run_id, {
                        "run_id": args.run_id, "snapshot_id": snap_id, "parts": parts})
                    sha_path.write_text(f"{enc_sha}  {encrypted_name}\n")
                    run([*rclone_base(rclone_cfg), "copyto", str(sha_path), f"{snaps_remote}/{sha_path.name}"])
                else:
                    with tarfile.open(bundle_tar, "w") as tf:
                        tf.add(manifest_path, arcname="manifest.json")
                        tf.add(db_dump, arcname="db.dump")
                        tf.add(files_tar, arcname="files.tar.gz")
                        if broker_checkpoint.exists():
                            tf.add(broker_checkpoint, arcname="lab-broker.db")
                    # Drop large intermediates before encryption/upload so the runner's
                    # transient disk peak stays ~2x instead of ~3x the snapshot size.
                    for tmp_stage in (files_tar, db_dump, broker_checkpoint):
                        try:
                            tmp_stage.unlink()
                        except FileNotFoundError:
                            pass

                    run(["age", "-r", recipient, "-o", str(encrypted_path), str(bundle_tar)])
                    try:
                        bundle_tar.unlink()
                    except FileNotFoundError:
                        pass
                    enc_sha = sha256_file(encrypted_path)
                    enc_size = encrypted_path.stat().st_size
                    parts = []
                    sha_path.write_text(f"{enc_sha}  {encrypted_name}\n")
                    run([*rclone_base(rclone_cfg), "copyto", str(encrypted_path), f"{snaps_remote}/{encrypted_name}"])
                    run([*rclone_base(rclone_cfg), "copyto", str(sha_path), f"{snaps_remote}/{sha_path.name}"])

            if parts:
                listed = run([*rclone_base(rclone_cfg), "lsjson", snaps_remote], capture=True)
                listed_items = json.loads(listed.stdout or "[]")
                listed_parts = {str(it.get("Name")): int(it.get("Size", -1)) for it in listed_items
                                if not it.get("IsDir") and ".part-" in str(it.get("Name", ""))}
                remote_total = 0
                for part in parts:
                    if listed_parts.get(part["name"]) != part["size"]:
                        raise RuntimeError(f"Uploaded snapshot part verification failed: {part['name']}")
                    remote_total += part["size"]
                    # Re-download verification of every part doubles save time
                    # (a multi-GB download + hash per part). By default we
                    # trust rclone's successful upload + the remote size
                    # listing above + locally computed hashes recorded in
                    # latest.json; restore additionally authenticates every
                    # age STREAM chunk and the overall sha256. Set
                    # ARTEX_SNAPSHOT_VERIFY_DOWNLOAD=1 to restore the strict
                    # download-and-hash check of every part.
                    if os.environ.get("ARTEX_SNAPSHOT_VERIFY_DOWNLOAD", "").strip().lower() in ("1", "true", "yes"):
                        check_path = tmp_dir / "verify-part.bin"
                        try:
                            run([*rclone_base(rclone_cfg), "copyto", f"{snaps_remote}/{part['name']}", str(check_path)])
                            if check_path.stat().st_size != part["size"] or sha256_file(check_path) != part["sha256"]:
                                raise RuntimeError(f"Uploaded snapshot part hash verification failed: {part['name']}")
                        finally:
                            check_path.unlink(missing_ok=True)
            else:
                stat = rclone_stat(rclone_cfg, f"{snaps_remote}/{encrypted_name}")
                if not stat or int(stat.get("Size", -1)) != enc_size:
                    raise RuntimeError("Uploaded snapshot verification failed on remote Drive")

            latest_doc = {
                "format_version": 1,
                "snapshot_id": snap_id,
                "parts_verified": True if parts else False,
                "filename": encrypted_name,
                "sha256": enc_sha,
                "size": enc_size,
                "kind": args.kind,
                "created_at": manifest["created_at"],
            }
            if parts:
                latest_doc["format_version"] = 2
                latest_doc["parts"] = parts
            latest_path.write_text(json.dumps(latest_doc, indent=2) + "\n")
            run([*rclone_base(rclone_cfg), "copyto", str(latest_path), remote_path(remote_dir, "latest.json")])

            # Published. Cleanup must never fail the save, and the pending
            # manifest is cleared BEFORE pruning: if pruning threw after
            # publish, a stale pending manifest would otherwise make the
            # next save reuse this snapshot id and overwrite the live parts.
            if parts:
                clear_pending_parts(rclone_cfg, snaps_remote, args.run_id)
            try:
                prune_snapshots(rclone_cfg, snaps_remote, keep=args.keep,
                                active_filename=encrypted_name, protected=(published_name,))
            except Exception as exc:
                print(f"WARN: retention prune failed (snapshot already published): {exc}", flush=True)
            if args.kind == "final" and run_cache_dir is not None:
                shutil.rmtree(run_cache_dir, ignore_errors=True)
            print(f"SAVED {snap_id} ({args.kind}, {enc_size} bytes)")
    return 0


def expected_parts(encrypted_path: Path, encrypted_name: str,
                   part_bytes: int = 1024 * 1024 * 1024) -> list[dict]:
    """Per-part (name, size, sha256) of the encrypted file without uploading."""
    out: list[dict] = []
    idx = 0
    with encrypted_path.open("rb") as fh:
        while True:
            h = hashlib.sha256()
            written = 0
            while written < part_bytes:
                buf = fh.read(min(4 * 1024 * 1024, part_bytes - written))
                if not buf:
                    break
                h.update(buf)
                written += len(buf)
            if written == 0:
                break
            out.append({"name": f"{encrypted_name}.part-{idx:04d}", "size": written, "sha256": h.hexdigest()})
            idx += 1
    return out


def _pending_parts_remote(snaps_remote: str, run_id: str) -> str:
    return snaps_remote.rsplit("/", 1)[0] + f"/control/pending-parts-{run_id}.json"


def load_pending_parts(tmp_dir: Path, snaps_remote: str, rclone_cfg: Path, run_id: str) -> dict | None:
    """Load the per-part hash manifest of an interrupted upload for this run."""
    if not run_id:
        return None
    remote = _pending_parts_remote(snaps_remote, run_id)
    local = tmp_dir / "pending-parts.json"
    try:
        res = subprocess.run([*rclone_base(rclone_cfg), "copyto", remote, str(local)],
                             capture_output=True, text=True, timeout=120)
        if res.returncode != 0 or not local.is_file():
            return None
        doc = json.loads(local.read_text() or "{}")
        if doc.get("run_id") == run_id and doc.get("snapshot_id"):
            return doc
    except Exception:
        return None
    return None


def save_pending_parts(rclone_cfg: Path, snaps_remote: str, run_id: str, doc: dict) -> None:
    if not run_id:
        return
    with tempfile.TemporaryDirectory() as tmp:
        local = Path(tmp) / "pending-parts.json"
        local.write_text(json.dumps(doc, indent=2) + "\n")
        subprocess.run([*rclone_minimal(rclone_cfg), "mkdir", snap_id_control_dir(snaps_remote)],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([*rclone_minimal(rclone_cfg), "copyto", str(local), _pending_parts_remote(snaps_remote, run_id)],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def clear_pending_parts(rclone_cfg: Path, snaps_remote: str, run_id: str) -> None:
    if not run_id:
        return
    try:
        subprocess.run([*rclone_minimal(rclone_cfg), "--drive-use-trash=false", "deletefile",
                        _pending_parts_remote(snaps_remote, run_id)],
                       check=False, timeout=90, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


def snap_id_control_dir(snaps_remote: str) -> str:
    return snaps_remote.rsplit("/", 1)[0] + "/control"


def delete_remote_prefix(rclone_cfg: Path, snaps_remote: str, encrypted_name: str) -> None:
    """Permanently delete every uploaded part/sha of one unpublished snapshot."""
    try:
        res = run([*rclone_base(rclone_cfg), "lsjson", snaps_remote], capture=True)
        items = json.loads(res.stdout or "[]")
    except Exception:
        return
    for item in items:
        if item.get("IsDir"):
            continue
        name = str(item.get("Name", ""))
        if name == encrypted_name or name == encrypted_name + ".sha256" or name.startswith(encrypted_name + ".part-"):
            try:
                subprocess.run(rclone_delete_cmd(rclone_cfg, f"{snaps_remote}/{name}"),
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass


def prune_snapshots(rclone_cfg: Path, snaps_remote: str, *, keep: int, active_filename: str, protected: tuple[str, ...] = ()) -> None:
    if keep <= 0:
        return
    res = run([*rclone_base(rclone_cfg), "lsjson", snaps_remote], capture=True)
    items = json.loads(res.stdout or "[]")
    groups: dict[str, list[dict]] = {}
    for item in items:
        if item.get("IsDir"):
            continue
        name = item["Name"]
        if not name.startswith("artex-state-"):
            continue
        for suffix in (".tar.gz.age", ".tar.age"):
            if suffix in name:
                base = name.split(suffix, 1)[0] + suffix
                groups.setdefault(base, []).append(item)
                break
    archives = sorted(groups, key=lambda n: n, reverse=True)
    for base in archives[keep:]:
        if base == active_filename or base in protected:
            continue
        for item in groups[base]:
            subprocess.run(rclone_delete_cmd(rclone_cfg, f"{snaps_remote}/{item['Name']}"), check=False)


def _extract_direct_gz_stream(fileobj, extract_dir: Path) -> dict:
    """Validate and extract a direct-v1 gzip tar stream into ROOT/extract_dir."""
    import gzip
    manifest = None
    cleared_root = False
    with gzip.GzipFile(fileobj=fileobj) as gz:
        with tarfile.open(fileobj=gz, mode="r|") as tf:
            for member in tf:
                name = member.name
                if name.startswith("/") or ".." in Path(name).parts:
                    raise RuntimeError(f"Unsafe tar member path rejected: {name!r}")
                if member.issym() or member.islnk():
                    link = member.linkname
                    if ".." in Path(link).parts:
                        raise RuntimeError(f"Unsafe tar symlink target rejected: {name!r} -> {link!r}")
                    if link.startswith("/") and not (member.issym() and _allowed_abs_symlink_target(link)):
                        raise RuntimeError(f"Unsafe tar symlink target rejected: {name!r} -> {link!r}")
                if name == "manifest.json":
                    fobj = tf.extractfile(member)
                    if fobj is None:
                        raise RuntimeError("manifest.json unreadable")
                    manifest = json.loads(fobj.read().decode("utf-8"))
                    if manifest.get("layout") != "direct-v1":
                        raise RuntimeError("not a direct-v1 snapshot")
                    if not cleared_root:
                        run([*maybe_sudo(), "rm", "-rf", str(ROOT / "data"), str(ROOT / "keys"), str(ROOT / "skills")])
                        cleared_root = True
                    continue
                if manifest is None:
                    raise RuntimeError("manifest.json must be first in snapshot")
                if name in ("db.dump", "lab-broker.db"):
                    tf.extract(member, extract_dir, filter="fully_trusted")
                elif name in ("data", "keys", "skills") or name.startswith(("data/", "keys/", "skills/")):
                    tf.extract(member, ROOT, filter="fully_trusted")
    if manifest is None:
        raise RuntimeError("manifest.json missing from decrypted snapshot")
    return manifest


def _finalize_direct_restore(manifest: dict, extract_dir: Path, compose_file: str,
                             args: argparse.Namespace, latest: dict) -> None:
    allowed_files = {'db.dump', 'lab-broker.db'}
    if 'db.dump' not in manifest.get('files', {}) or not set(manifest['files']) <= allowed_files:
        raise RuntimeError('Unexpected direct snapshot manifest files')
    for fname, meta in manifest["files"].items():
        fpath = extract_dir / fname
        if not fpath.is_file():
            raise RuntimeError(f"Missing {fname} in decrypted snapshot")
        if sha256_file(fpath) != meta["sha256"]:
            raise RuntimeError(f"Inner file {fname} SHA-256 mismatch")
    with (extract_dir / "db.dump").open("rb") as f:
        proc = subprocess.run(
            ["docker", "compose", "-f", compose_file, "exec", "-T", "postgres",
             "pg_restore", "-U", args.pg_user, "-d", args.pg_db,
             "--clean", "--if-exists", "--no-owner", "--no-privileges"],
            cwd=str(ROOT), stdin=f, stderr=subprocess.PIPE)
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", errors="replace")
            raise RuntimeError(f"pg_restore failed (code={proc.returncode}): {err}")
    if (ROOT / "keys").exists():
        run([*maybe_sudo(), "chmod", "700", str(ROOT / "keys")])
        for k in (ROOT / "keys").glob("*.key"):
            run([*maybe_sudo(), "chmod", "600", str(k)])
    run([*maybe_sudo(), "rm", "-rf", str(ROOT / ".lab-runtime-state")])
    if 'lab-broker.db' in manifest['files'] and (ROOT / "scripts/lab/ledger.py").is_file():
        run([*maybe_sudo(), sys.executable, str(ROOT / "scripts/lab/ledger.py"),
             "restore", "--directory", str(ROOT / ".lab-runtime-state"),
             "--file", str(extract_dir / "lab-broker.db")])
    print(f"RESTORED {latest['snapshot_id']}")


def restore_direct_gz_streaming(enc_local: Path, identity_file: Path, compose_file: str,
                                args: argparse.Namespace, latest: dict, tmp_dir: Path) -> None:
    """Stream age-decrypt -> gunzip -> tar extract for direct-v1 .tar.gz.age snapshots."""
    age_err_path = tmp_dir / "restore-age.err"
    with age_err_path.open("wb") as ae:
        p_age = subprocess.Popen(
            ["age", "-d", "-i", str(identity_file), str(enc_local)],
            stdout=subprocess.PIPE, stderr=ae)
        assert p_age.stdout is not None
        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(mode=0o700)
        manifest = _extract_direct_gz_stream(p_age.stdout, extract_dir)
        rc_age = p_age.wait()
    if rc_age != 0:
        raise RuntimeError(f"age decrypt failed (rc={rc_age}): {age_err_path.read_text(errors='replace')[-400:]}")
    _finalize_direct_restore(manifest, extract_dir, compose_file, args, latest)


def restore_multipart_direct_gz(rclone_cfg: Path, snaps_remote: str, latest: dict,
                                identity_file: Path, compose_file: str,
                                args: argparse.Namespace, tmp_dir: Path) -> None:
    """Restore a multipart-uploaded direct-v1 .tar.gz.age snapshot by streaming parts."""
    import threading
    parts = latest.get("parts") or []
    if not parts:
        raise RuntimeError("latest.json parts list is empty")
    part_dir = tmp_dir / "parts"
    part_dir.mkdir(mode=0o700)
    extract_dir = tmp_dir / "extracted"
    extract_dir.mkdir(mode=0o700)
    age_err_path = tmp_dir / "restore-age.err"
    with age_err_path.open("wb") as ae:
        p_age = subprocess.Popen(
            ["age", "-d", "-i", str(identity_file)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=ae)
        assert p_age.stdin is not None and p_age.stdout is not None
        result: dict = {"manifest": None, "error": None}
        def _reader() -> None:
            try:
                result["manifest"] = _extract_direct_gz_stream(p_age.stdout, extract_dir)
            except Exception as e:  # propagate after writer finishes
                result["error"] = e
                # Unblock the writer: close our read end and stop age so a
                # blocked stdin.write() gets BrokenPipe instead of hanging
                # forever (e.g. tar extraction failed on a bad member/disk).
                try:
                    if p_age.stdout is not None:
                        p_age.stdout.close()
                except Exception:
                    pass
                try:
                    p_age.kill()
                except Exception:
                    pass
        th = threading.Thread(target=_reader, daemon=True)
        th.start()
        h_total = hashlib.sha256()
        try:
            for i, part in enumerate(parts):
                if result["error"] is not None:
                    raise result["error"]
                pname = part.get("name", "")
                if not pname or "/" in pname or ".." in pname:
                    raise RuntimeError(f"Unsafe snapshot part name: {pname!r}")
                local = part_dir / f"part-{i:04d}"
                print(f"RESTORE part {i + 1}/{len(parts)} downloading ({part.get('size')} bytes)", flush=True)
                run([*rclone_base(rclone_cfg), "copyto", f"{snaps_remote}/{pname}", str(local)])
                if local.stat().st_size != int(part.get("size", -1)):
                    raise RuntimeError(f"Snapshot part size mismatch: {pname}")
                expected_part_sha = part.get("sha256") or ""
                if expected_part_sha and sha256_file(local) != expected_part_sha:
                    raise RuntimeError(f"Snapshot part SHA-256 mismatch: {pname}")
                with local.open("rb") as fh:
                    while True:
                        if result["error"] is not None:
                            raise result["error"]
                        buf = fh.read(4 * 1024 * 1024)
                        if not buf:
                            break
                        h_total.update(buf)
                        try:
                            p_age.stdin.write(buf)
                        except (BrokenPipeError, OSError):
                            if result["error"] is not None:
                                raise result["error"]
                            raise
                local.unlink()
                print(f"RESTORE part {i + 1}/{len(parts)} streamed", flush=True)
            p_age.stdin.close()
        except Exception:
            try:
                p_age.kill()
            except Exception:
                pass
            try:
                if p_age.stdin is not None:
                    p_age.stdin.close()
            except Exception:
                pass
            th.join(timeout=10)
            if result["error"] is not None:
                raise result["error"]
            raise
        th.join()
        rc_age = p_age.wait()
    if result["error"] is not None:
        raise result["error"]
    if rc_age != 0:
        raise RuntimeError(f"age decrypt failed (rc={rc_age}): {age_err_path.read_text(errors='replace')[-400:]}")
    expected_total_sha = str(latest.get("sha256", "") or "")
    if len(expected_total_sha) == 64:
        actual_total_sha = h_total.hexdigest()
        if actual_total_sha != expected_total_sha:
            raise RuntimeError(
                f"Snapshot overall SHA-256 mismatch: expected {expected_total_sha}, got {actual_total_sha}; "
                "refusing to finalize a spliced/corrupt part set")
    manifest = result["manifest"]
    if manifest is None:
        raise RuntimeError("manifest.json missing from decrypted snapshot")
    _finalize_direct_restore(manifest, extract_dir, compose_file, args, latest)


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

        if not latest.get("parts"):
            # Pointer without a parts list (e.g. an older format_version 1
            # document): discover `<filename>.part-*` objects on Drive and
            # restore them in order. Per-part hashes are then unavailable,
            # but part sizes, the overall sha256 check, and age STREAM
            # authentication still protect integrity.
            try:
                st = run([*rclone_base(rclone_cfg), "lsjson", remote_path(remote_dir, "snapshots")], capture=True)
                found = [{"name": str(it.get("Name")), "size": int(it.get("Size", -1))}
                         for it in json.loads(st.stdout or "[]")
                         if not it.get("IsDir") and str(it.get("Name", "")).startswith(filename + ".part-")]
                found.sort(key=lambda d: d["name"])
                if found:
                    latest["parts"] = found
                    print(f"Pointer had no parts list; discovered {len(found)} part objects for {filename}", flush=True)
            except Exception as exc:
                print(f"WARN: part discovery failed: {exc}", flush=True)

        if latest.get("parts"):
            print(f"RESTORING {latest['snapshot_id']} multipart parts={len(latest['parts'])} size={latest.get('size')}", flush=True)
            restore_multipart_direct_gz(rclone_cfg, remote_path(remote_dir, "snapshots"),
                                        latest, identity_file, compose_file, args, tmp_dir)
            return 0

        enc_local = tmp_dir / filename
        bundle_tar = tmp_dir / "bundle.tar"
        run([*rclone_base(rclone_cfg), "copyto", remote_path(remote_dir, f"snapshots/{filename}"), str(enc_local)])

        actual_sha = sha256_file(enc_local)
        if actual_sha != expected_sha:
            raise RuntimeError(f"Encrypted snapshot SHA-256 mismatch: expected {expected_sha}, got {actual_sha}")

        if filename.endswith(".tar.gz.age"):
            restore_direct_gz_streaming(enc_local, identity_file, compose_file, args, latest, tmp_dir)
            return 0

        run(["age", "-d", "-i", str(identity_file), "-o", str(bundle_tar), str(enc_local)])
        verify_safe_tar(bundle_tar)
        extract_dir = tmp_dir / "extracted"
        extract_dir.mkdir(mode=0o700)
        with tarfile.open(bundle_tar, "r:*") as tf:
            mf = tf.extractfile("manifest.json")
            if mf is None:
                raise RuntimeError("manifest.json missing from decrypted snapshot")
            manifest = json.loads(mf.read().decode("utf-8"))
        layout = manifest.get("layout", "bundle-v1")

        def pg_restore_file(dump_path: Path) -> None:
            with dump_path.open("rb") as f:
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

        def fix_keys_and_broker() -> None:
            if (ROOT / "keys").exists():
                run([*maybe_sudo(), "chmod", "700", str(ROOT / "keys")])
                for k in (ROOT / "keys").glob("*.key"):
                    run([*maybe_sudo(), "chmod", "600", str(k)])
            run([*maybe_sudo(), "rm", "-rf", str(ROOT / ".lab-runtime-state")])
            if 'lab-broker.db' in manifest['files'] and (ROOT / "scripts/lab/ledger.py").is_file():
                run([*maybe_sudo(), sys.executable, str(ROOT / "scripts/lab/ledger.py"),
                     "restore", "--directory", str(ROOT / ".lab-runtime-state"),
                     "--file", str(extract_dir / "lab-broker.db")])

        if layout == "direct-v1":
            allowed_files = {'db.dump', 'lab-broker.db'}
            if 'db.dump' not in manifest.get('files', {}) or not set(manifest['files']) <= allowed_files:
                raise RuntimeError('Unexpected direct snapshot manifest files')
            small_members = ["manifest.json", "db.dump"]
            if "lab-broker.db" in manifest["files"]:
                small_members.append("lab-broker.db")
            run([*maybe_sudo(), "tar", "-xf", str(bundle_tar), "-C", str(extract_dir), *small_members])
            for fname, meta in manifest["files"].items():
                fpath = extract_dir / fname
                if not fpath.is_file():
                    raise RuntimeError(f"Missing {fname} in decrypted snapshot")
                if sha256_file(fpath) != meta["sha256"]:
                    raise RuntimeError(f"Inner file {fname} SHA-256 mismatch")
            pg_restore_file(extract_dir / "db.dump")
            run([*maybe_sudo(), "rm", "-rf", str(ROOT / "data"), str(ROOT / "keys"), str(ROOT / "skills")])
            run([*maybe_sudo(), "tar", "-xf", str(bundle_tar), "-C", str(ROOT), "data", "keys", "skills"])
            fix_keys_and_broker()
            print(f"RESTORED {latest['snapshot_id']}")
            return 0

        # Legacy bundle-v1 layout (nested files.tar.gz)
        with tarfile.open(bundle_tar, "r:*") as tf:
            tf.extractall(extract_dir)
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
        pg_restore_file(extract_dir / "db.dump")

        run([*maybe_sudo(), "rm", "-rf", str(ROOT / "data"), str(ROOT / "keys"), str(ROOT / "skills")])
        run([*maybe_sudo(), "tar", "-xzf", str(files_tar), "-C", str(ROOT)])
        fix_keys_and_broker()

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
            run([*rclone_minimal(rclone_cfg), "mkdir", remote_path(args.remote_dir, "control")])
            run([*rclone_minimal(rclone_cfg), "copyto", str(p), marker])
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
        try:
            subprocess.run([*rclone_minimal(rclone_cfg), "--drive-use-trash=false", "deletefile", marker],
                           check=False, timeout=90,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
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
    sp_save.add_argument("--keep", "--retention", dest="keep", type=int, default=3)
    sp_save.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", ""))
    sp_save.add_argument("--stream-upload", action="store_true",
                         help="stream tar|age|rclone rcat directly to Drive (no local bundle/encrypted copies)")

    sp_restore = sub.add_parser("restore", parents=[common])
    sp_restore.add_argument("--age-identity", "--age-identity-file", dest="age_identity", required=True)
    sp_restore.add_argument("--confirm-fresh-install", action="store_true")

    sp_ctrl = sub.add_parser("control", parents=[common])
    sp_ctrl.add_argument("action", choices=["request-stop", "check-stop", "clear-stop", "check-remote", "save-url"])
    sp_ctrl.add_argument("--reason", default="")
    sp_ctrl.add_argument("--file", default="")

    return p


class SnapshotDeadline(SystemExit):
    """Raised by SIGALRM when the save budget is exhausted."""


def _hard_deadline_seconds(default: int = 0) -> int:
    raw = os.environ.get("ARTEX_SNAPSHOT_DEADLINE_TS", "").strip()
    if not raw.isdigit():
        return default
    return max(0, int(raw) - int(time.time()))


def main() -> int:
    # If the caller gave us a wall-clock deadline, arm SIGALRM so a hung rclone
    # (Drive throttle, dead TCP socket) cannot outlive the step's budget.
    budget = _hard_deadline_seconds()
    if budget > 0:
        def _deadline(_sig, _frm):
            print("snapshot deadline reached (ARTEX_SNAPSHOT_DEADLINE_TS); aborting cleanly", file=sys.stderr, flush=True)
            raise SnapshotDeadline(75)
        signal.signal(signal.SIGALRM, _deadline)
        signal.alarm(budget)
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
