#!/usr/bin/env python3
"""Add missing bundled skill directories after restore, without replacing edits.

Source must be a trusted checkout/archive, not restored task content. The caller
stages it before restore. Existing destination names, including symlinks, are
always preserved; this script never loads skills, connects MCP or binds agents.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile

NAME = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
MAX_SKILL_BYTES = 16 * 1024 * 1024
MAX_FILES = 1024


def merge(source, destination):
    source = Path(source).absolute()
    destination = Path(destination).absolute()
    for root in (source, destination):
        if any(path.is_symlink() for path in (root, *root.parents)):
            raise RuntimeError("skill roots must not use symlinks")
    if not source.is_dir():
        raise RuntimeError("trusted bundled skill directory required")
    destination.mkdir(mode=0o755, parents=True, exist_ok=True)
    added, preserved = [], []
    for entry in sorted(source.iterdir()):
        if not NAME.fullmatch(entry.name) or entry.is_symlink() or not entry.is_dir():
            continue
        target = destination / entry.name
        if os.path.lexists(target):
            preserved.append(entry.name)
            continue
        if not (entry / "SKILL.md").is_file() or (entry / "SKILL.md").is_symlink():
            raise RuntimeError("bundled skill needs a regular SKILL.md")
        size, count = 0, 0
        for base, directories, files in os.walk(entry, followlinks=False):
            for name in directories + files:
                path = Path(base) / name
                info = path.lstat()
                if stat.S_ISLNK(info.st_mode) or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise RuntimeError("bundled skills must contain only regular files/directories")
                count += 1
                size += info.st_size if stat.S_ISREG(info.st_mode) else 0
                if count > MAX_FILES or size > MAX_SKILL_BYTES:
                    raise RuntimeError("bundled skill exceeds import budget")
        # Sibling staging keeps publication atomic, and cleanup never removes an
        # existing owner directory. Session global lock prevents other importers.
        temporary = Path(tempfile.mkdtemp(prefix=".bundled-skill-", dir=destination))
        try:
            staged = temporary / entry.name
            shutil.copytree(entry, staged)
            for base, directories, files in os.walk(staged):
                Path(base).chmod(0o755)
                for name in files:
                    path = Path(base) / name
                    path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
            if os.path.lexists(target):
                preserved.append(entry.name)
                continue
            staged.rename(target)
            added.append(entry.name)
        finally:
            shutil.rmtree(temporary)
    return {"added": added, "preserved_existing": preserved,
            "existing_skills_overwritten": False, "bindings_changed": False,
            "execution_attempted": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    print(json.dumps(merge(args.source, args.destination), sort_keys=True))
