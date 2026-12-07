#!/usr/bin/env python3
"""Trusted Linux host daemon shutdown with scoped PID identity. BUILD ONLY.

Never an HTTP/MCP tool. A pidfd pins the process identity before signals; only
fixed copied host-code daemons under a root-owned private runtime are eligible.
Forced termination is reported as incomplete cleanup, never graceful success.
"""
import argparse
import os
from pathlib import Path
import select
import signal
import stat

SERVICES={'static-daemon':'static_daemon.py','static-toolbox':'static_toolbox_daemon.py',
          'fixture-allocator':'analysis_scheduler.py','static-allocator':'static_scheduler.py','dynamic-allocator':'dynamic_scheduler.py'}


def wait(fd,seconds):
    poll=select.poll();poll.register(fd,select.POLLIN)
    return bool(poll.poll(seconds*1000))


def stop(runtime,service,seconds):
    runtime=Path(runtime)
    if os.geteuid()!=0 or not runtime.is_absolute() or any(p.is_symlink() for p in (runtime,*runtime.parents)):
        raise ValueError('trusted root shutdown and fixed private runtime required')
    info=runtime.stat()
    if info.st_uid!=0 or info.st_mode&0o022:raise ValueError('root-owned non-writable runtime required')
    pidfile=runtime/(service+'.pid')
    if not pidfile.exists():return True
    info=pidfile.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=10002 or info.st_mode&0o077 or info.st_size>32 or info.st_nlink!=1:
        raise ValueError('private daemon identity file required')
    raw=pidfile.read_text().strip()
    if not raw:return True
    if not raw.isdecimal() or not 1<int(raw)<2**31:raise ValueError('daemon identity unavailable')
    pid=int(raw)
    try:fd=os.pidfd_open(pid)
    except ProcessLookupError:return True
    try:
        if wait(fd,0):return True
        proc=Path('/proc')/str(pid)
        fields={line.split(':',1)[0]:line.split(':',1)[1].strip() for line in (proc/'status').read_text().splitlines() if ':' in line}
        if fields.get('Uid','').split()!=['10002']*4:raise ValueError('daemon owner mismatch')
        argv=(proc/'cmdline').read_bytes().split(b'\0')
        expected=str(runtime/'host-code'/SERVICES[service]).encode()
        if len(argv)<2 or argv[1]!=expected or b'--state-dir' not in argv:raise ValueError('daemon command identity mismatch')
        try:signal.pidfd_send_signal(fd,signal.SIGTERM)
        except ProcessLookupError:return True
        if wait(fd,seconds):return True
        try:signal.pidfd_send_signal(fd,signal.SIGKILL)
        except ProcessLookupError:pass
        wait(fd,5)
        return False
    finally:os.close(fd)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--runtime-dir',required=True)
    parser.add_argument('--service',choices=tuple(SERVICES),required=True);parser.add_argument('--seconds',type=int,default=45)
    args=parser.parse_args()
    if not 1<=args.seconds<=120:raise ValueError('bounded shutdown grace required')
    graceful=stop(args.runtime_dir,args.service,args.seconds)
    print('Trusted daemon exited or was absent; cleanup is not attested' if graceful else 'Trusted daemon required forced stop; cleanup incomplete, retain private state')
    return 0 if graceful else 1

if __name__=='__main__':
    try:raise SystemExit(main())
    except (OSError,ValueError,KeyError):raise SystemExit('Trusted daemon shutdown unavailable; no unrelated process signalled') from None
