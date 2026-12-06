#!/usr/bin/env python3
"""Trusted host ledger checkpoint/restore. Never handles credential files.

SQLite online backup yields a consistent checkpoint without copying live database
pages/WAL files. The encrypted snapshot manager owns the resulting checkpoint.
"""
import argparse
from contextlib import closing
import os
from pathlib import Path
import sqlite3
import stat
import time
import urllib.parse

MAX_BYTES = 64 * 1024 * 1024
COLUMNS = {'id','profile','state','created','run_id','remote_status','conclusion'}


def regular(path):
    path = Path(path)
    if not path.is_absolute() or any(parent.is_symlink() for parent in (path,*path.parents)):
        raise ValueError('ledger paths must be absolute and not traverse symlinks')
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        raise ValueError('invalid ledger checkpoint')
    return path


def validate(connection):
    if connection.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
        raise ValueError('ledger integrity check failed')
    objects = connection.execute("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
    if objects != [('table','sessions')]:
        raise ValueError('unexpected ledger schema')
    columns = {row[1] for row in connection.execute('PRAGMA table_info(sessions)')}
    # Older ledgers without run-status columns are migrated by Broker on startup.
    if not {'id','profile','state','created'} <= columns <= COLUMNS:
        raise ValueError('invalid ledger columns')


def copy_database(source, destination):
    source, destination = regular(source), Path(destination)
    if not destination.is_absolute() or any(parent.is_symlink() for parent in (destination,*destination.parents)):
        raise ValueError('invalid ledger destination')
    deadline = time.monotonic() + 20
    def progress(*args):
        if time.monotonic() > deadline:
            raise TimeoutError('ledger checkpoint deadline')
    fd = os.open(destination, os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0), 0o600)
    os.close(fd)
    try:
        uri = 'file:'+urllib.parse.quote(str(source))+'?mode=ro'
        with closing(sqlite3.connect(uri, uri=True, timeout=5)) as reader, closing(sqlite3.connect(destination)) as writer:
            reader.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
            validate(reader)
            reader.backup(writer, pages=128, progress=progress, sleep=0.05)
            validate(writer)
        if destination.stat().st_size > MAX_BYTES:
            raise ValueError('ledger capacity exceeded')
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def backup(directory, output):
    directory = Path(directory)
    if not directory.exists():
        return False
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise ValueError('private broker directory required')
    source = directory/'broker.db'
    if not source.exists():
        return False
    copy_database(source, output)
    return True


def restore(source, directory, uid=10002, gid=10002):
    directory = Path(directory)
    if not directory.is_absolute() or any(parent.is_symlink() for parent in (directory,*directory.parents)):
        raise ValueError('invalid private broker directory')
    if directory.exists():
        raise ValueError('restore requires fresh broker directory')
    directory.mkdir(mode=0o700)
    try:
        copy_database(source, directory/'broker.db')
        os.chown(directory/'broker.db',uid,gid)
        os.chown(directory,uid,gid)
    except Exception:
        (directory/'broker.db').unlink(missing_ok=True)
        directory.rmdir()
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('backup','restore'))
    parser.add_argument('--directory', required=True)
    parser.add_argument('--file', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == 'backup':
        found = backup(args.directory,args.file)
        if found and 'SUDO_UID' in os.environ:
            os.chown(args.file,int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID']))
        print('Broker ledger checkpoint prepared' if found else 'No broker ledger present')
    else:
        restore(args.file,args.directory)
        print('Broker ledger restored; credentials are not part of ledger')


if __name__ == '__main__':
    try: main()
    except Exception:
        raise SystemExit('Broker ledger operation rejected (details withheld)') from None
