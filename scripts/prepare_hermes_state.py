#!/usr/bin/env python3
"""Create or repair root-owned Hermes state with the snapshot manager's exact policy.

Run as root before starting Hermes in the shared ARTEX container. Refuse symlinks,
hardlinks, and special files instead of letting Hermes follow state outside its
private home. ARTEX runner commands remain unprivileged and isolated separately.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

HERMES_UID = 0
HERMES_GID = 0
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
DEFAULT_ROOT = Path("/app/data/hermes")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _open_directory_path(path: Path) -> int:
    """Open/create only the final path component, refusing symlink parents."""
    path = Path(path)
    if not path.is_absolute():
        path = Path.cwd() / path
    if path.name in ("", ".", "..") or ".." in path.parts:
        raise ValueError("Hermes state path must name a directory without parent traversal")

    current = os.open(path.anchor, _DIR_FLAGS)
    try:
        parts = path.parts[1:]
        for index, part in enumerate(parts):
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=current)
            except FileNotFoundError:
                if index != len(parts) - 1:
                    raise
                os.mkdir(part, PRIVATE_DIR_MODE, dir_fd=current)
                child = os.open(part, _DIR_FLAGS, dir_fd=current)
            os.close(current)
            current = child
        result, current = current, -1
        return result
    finally:
        if current >= 0:
            os.close(current)


def _secure_tree(directory_fd: int, uid: int, gid: int, root_device: int | None = None) -> None:
    directory_stat = os.fstat(directory_fd)
    if root_device is None:
        root_device = directory_stat.st_dev
    elif directory_stat.st_dev != root_device:
        raise ValueError("Hermes state crosses a filesystem boundary")
    os.fchown(directory_fd, uid, gid)
    os.fchmod(directory_fd, PRIVATE_DIR_MODE)

    # Use a duplicate: scandir owns and closes the descriptor it receives.
    with os.scandir(os.dup(directory_fd)) as entries:
        for entry in entries:
            item_stat = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(item_stat.st_mode):
                child_fd = os.open(entry.name, _DIR_FLAGS, dir_fd=directory_fd)
                try:
                    opened_stat = os.fstat(child_fd)
                    if not stat.S_ISDIR(opened_stat.st_mode) or opened_stat.st_dev != root_device:
                        raise ValueError("Hermes state changed or crosses a filesystem boundary")
                    _secure_tree(child_fd, uid, gid, root_device)
                finally:
                    os.close(child_fd)
                continue

            if not stat.S_ISREG(item_stat.st_mode) or item_stat.st_nlink != 1:
                raise ValueError("Hermes state contains a symlink, hardlink, or non-regular file")
            file_fd = os.open(entry.name, _FILE_FLAGS, dir_fd=directory_fd)
            try:
                opened_stat = os.fstat(file_fd)
                if not stat.S_ISREG(opened_stat.st_mode) or opened_stat.st_nlink != 1 or opened_stat.st_dev != root_device:
                    raise ValueError("Hermes state changed or crosses a filesystem boundary")
                os.fchown(file_fd, uid, gid)
                os.fchmod(file_fd, PRIVATE_FILE_MODE)
            finally:
                os.close(file_fd)


def prepare_state(root: Path = DEFAULT_ROOT, uid: int = HERMES_UID, gid: int = HERMES_GID) -> None:
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise OSError("secure Hermes state setup requires O_NOFOLLOW and O_DIRECTORY support")
    directory_fd = _open_directory_path(Path(root))
    try:
        opened_stat = os.fstat(directory_fd)
        if not stat.S_ISDIR(opened_stat.st_mode):
            raise ValueError("Hermes state root is not a directory")
        _secure_tree(directory_fd, uid, gid)
    finally:
        os.close(directory_fd)


def main() -> int:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("[hermes-state] root privileges are required to set ownership to root:root", file=sys.stderr)
        return 1
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_ROOT
    if len(sys.argv) > 2:
        print("usage: prepare_hermes_state.py [STATE_DIRECTORY]", file=sys.stderr)
        return 2
    try:
        prepare_state(root)
    except (OSError, ValueError) as exc:
        # Do not print filenames or data from a mutable state tree to service logs.
        print(f"[hermes-state] refused unsafe or inaccessible state ({type(exc).__name__})", file=sys.stderr)
        return 1
    print("[hermes-state] root ownership and private mode policy verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
