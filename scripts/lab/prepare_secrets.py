#!/usr/bin/env python3
"""Trusted HOST bootstrap only. Never run inside the agent container.

Receives ARTEX_LAB_PAT from one workflow step, writes broker-only files, and
never prints values. Requires root for distinct container UID ownership.
"""
import argparse
import os
from pathlib import Path
import secrets
import stat


def check_path(path):
    path=Path(path)
    if not path.is_absolute():
        raise ValueError('absolute runtime paths required')
    if any(part.is_symlink() for part in (path,*path.parents)):
        raise ValueError('runtime paths must not traverse symlinks')
    return path


def prepare(directory, state_directory, pat, broker_uid=10002, agent_uid=10001, gid=10002):
    if not isinstance(pat,str) or len(pat)<32 or any(c.isspace() for c in pat):
        raise ValueError('missing or invalid PAT; configure GitHub Secret')
    directory=check_path(directory)
    state=check_path(state_directory)
    if directory.exists():
        raise ValueError('secret directory must be fresh; never overwrite active keys')
    if state.exists():
        info=state.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=broker_uid or info.st_mode & 0o077:
            raise ValueError('existing broker state must be private and correctly owned')
    else:
        state.mkdir(mode=0o700,parents=True)
        os.chown(state,broker_uid,gid)
    directory.mkdir(mode=0o700)
    caller=secrets.token_urlsafe(48)
    try:
        for name,value,uid in [('pat',pat,broker_uid),('caller-broker',caller,broker_uid),('caller-agent',caller,agent_uid)]:
            fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o400)
            with os.fdopen(fd,'w') as target:
                os.fchown(target.fileno(),uid,gid)
                target.write(value+'\n')
                target.flush()
                os.fsync(target.fileno())
    except Exception:
        for path in directory.iterdir(): path.unlink()
        directory.rmdir()
        raise


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--directory',required=True)
    parser.add_argument('--state-dir',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    pat=os.environ.pop('ARTEX_LAB_PAT','')
    if os.geteuid()!=0:
        raise SystemExit('Trusted host bootstrap requires root for file ownership')
    try:
        prepare(args.directory,args.state_dir,pat)
    except Exception:
        raise SystemExit('Lab credential bootstrap rejected; inspect private runtime configuration') from None
    print('Broker credentials prepared; values withheld')


if __name__=='__main__': main()
