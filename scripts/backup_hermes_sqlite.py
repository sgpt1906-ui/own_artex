#!/usr/bin/env python3
"""Create an online, SQLite-consistent copy of Hermes's gateway state DB.

Hermes runs as root with HERMES_HOME=/app/data/hermes and uses state.db. The
gateway may keep uncheckpointed transactions in state.db-wal while ARTEX takes
a Drive checkpoint. SQLite's online backup API gives the snapshot a
transactionally consistent database without copying the live WAL/SHM files,
while retaining the root-owned state policy.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time


SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
BACKUP_TIMEOUT_SECONDS = 120.0


def backup_database(source: Path, destination: Path, *, optional: bool = False) -> bool:
    """Back up *source* into a new file and preserve its ownership/mode metadata."""
    try:
        source_lstat = source.lstat()
    except FileNotFoundError:
        if any(Path(str(source) + suffix).exists() for suffix in SIDECAR_SUFFIXES):
            raise RuntimeError("Hermes SQLite sidecar exists without state.db") from None
        if optional:
            return False
        raise
    if not stat.S_ISREG(source_lstat.st_mode):
        raise RuntimeError("Hermes state.db must be a regular, non-symlink file")
    if destination.exists() or destination.is_symlink():
        raise RuntimeError("refusing to overwrite the Hermes SQLite backup destination")
    if os.geteuid() != 0 and (source_lstat.st_uid != os.getuid() or source_lstat.st_gid != os.getgid()):
        # A non-root snapshot process cannot recreate the original owner on the
        # backup file. The caller will retry this helper through passwordless sudo.
        raise PermissionError("root is required to preserve Hermes state.db ownership")

    deadline = time.monotonic() + BACKUP_TIMEOUT_SECONDS
    src: sqlite3.Connection | None = None
    dst: sqlite3.Connection | None = None
    try:
        # Do not follow a state.db symlink or change the live gateway's journal
        # mode. Read-only SQLite still reads committed pages from the WAL.
        uri = source.resolve().as_uri() + "?mode=ro"
        src = sqlite3.connect(uri, uri=True, timeout=15.0)
        dst = sqlite3.connect(str(destination), timeout=15.0)

        def progress(status: int, remaining: int, total: int) -> None:
            if time.monotonic() > deadline:
                raise TimeoutError("Hermes SQLite online backup exceeded its deadline")

        src.backup(dst, pages=256, progress=progress, sleep=0.05)
        mode = dst.execute("PRAGMA journal_mode=DELETE").fetchone()
        if not mode or str(mode[0]).lower() != "delete":
            raise RuntimeError("could not make the Hermes SQLite backup self-contained")
        check = dst.execute("PRAGMA integrity_check").fetchone()
        if not check or check[0] != "ok":
            raise RuntimeError("Hermes SQLite backup failed integrity_check")
        dst.close()
        dst = None
        src.close()
        src = None

        # Preserve the source metadata so numeric-owner extraction restores
        # the gateway's state to root:root, not to the snapshot runner.
        if os.geteuid() == 0:
            os.chown(destination, source_lstat.st_uid, source_lstat.st_gid)
        elif destination.stat().st_uid != source_lstat.st_uid or destination.stat().st_gid != source_lstat.st_gid:
            raise PermissionError("cannot preserve Hermes state.db ownership")
        os.chmod(destination, stat.S_IMODE(source_lstat.st_mode))
        os.utime(destination, ns=(source_lstat.st_atime_ns, source_lstat.st_mtime_ns))
    except BaseException:
        if dst is not None:
            dst.close()
        if src is not None:
            src.close()
        destination.unlink(missing_ok=True)
        for suffix in SIDECAR_SUFFIXES:
            Path(str(destination) + suffix).unlink(missing_ok=True)
        raise

    # A DELETE-mode backup should not need sidecars. Refuse to archive anything
    # unexpected rather than silently allowing a second, potentially stale DB.
    for suffix in SIDECAR_SUFFIXES:
        if Path(str(destination) + suffix).exists():
            destination.unlink(missing_ok=True)
            Path(str(destination) + suffix).unlink(missing_ok=True)
            raise RuntimeError("Hermes SQLite backup unexpectedly created a sidecar")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--optional", action="store_true", help="succeed if the Hermes DB has not been created yet")
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    created = backup_database(args.source, args.destination, optional=args.optional)
    print("Hermes SQLite online backup complete" if created else "Hermes state.db not present")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Hermes SQLite backup failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
