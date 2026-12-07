#!/usr/bin/env python3
"""Fixed root-only one-shot operations with numeric UID/GID and a clean env.

Unlike sudo -u '#10002', subprocess setuid does not require an NSS/passwd entry.
Never accepts an executable, arbitrary environment, caller token or payload path.
"""
import argparse
import os
from pathlib import Path
import stat
import subprocess

OPERATIONS={'quiesce':'quiesce_analysis.py','checkpoint':'analysis_persistence.py'}
def run(runtime,state,operation,remote=None):
    if os.geteuid()!=0 or operation not in OPERATIONS:raise ValueError('fixed trusted root operation required')
    runtime,state=Path(runtime),Path(state)
    for path in (runtime,state):
        if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('fixed non-symlink paths required')
    info=runtime.stat()
    if info.st_uid!=0 or info.st_mode&0o022:raise ValueError('immutable runtime required')
    info=state.stat()
    if info.st_uid!=10002 or info.st_mode&0o077:raise ValueError('private analysis state required')
    code=runtime/'host-code'/OPERATIONS[operation];info=code.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise ValueError('immutable trusted operation source required')
    command=['/usr/bin/python3',str(code)]
    home=runtime
    env={'PATH':'/usr/local/bin:/usr/bin:/bin','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1'}
    if operation=='quiesce':
        if remote is not None:raise ValueError('quiesce does not accept a remote')
        command+=['--runtime-dir',str(runtime),'--state-dir',str(state)]
    else:
        if not isinstance(remote,str) or ':' not in remote or remote.startswith(('-',':')) or any(c.isspace() for c in remote):raise ValueError('fixed configured remote required')
        home=runtime/'uploader';info=home.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=10002 or info.st_mode&0o077:raise ValueError('private uploader required')
        for name in ('rclone.conf','recipient'):
            path=home/name;info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=10002 or info.st_mode&0o077 or info.st_nlink!=1:raise ValueError('private uploader configuration required')
        env['RCLONE_CONFIG']=str(home/'rclone.conf')
        command+=['save','--state-dir',str(state),'--remote',remote,'--recipient-file',str(home/'recipient')]
    env['HOME']=str(home)
    return subprocess.run(command,cwd=runtime,env=env,user=10002,group=10002,extra_groups=[],umask=0o077,close_fds=True,timeout=1200).returncode

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--operation',required=True,choices=tuple(OPERATIONS))
    parser.add_argument('--runtime-dir',required=True);parser.add_argument('--state-dir',required=True);parser.add_argument('--remote')
    args=parser.parse_args()
    try:raise SystemExit(run(args.runtime_dir,args.state_dir,args.operation,args.remote))
    except Exception as exc:
        print('::error title=Trusted host operation::Fixed numeric-UID operation failed ('+type(exc).__name__+'); private details withheld')
        raise SystemExit(1)
