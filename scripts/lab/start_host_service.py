#!/usr/bin/env python3
"""Root-only fixed daemon launcher with clean environment. BUILD ONLY.

No caller-controlled command, shell, environment inheritance or automatic
restart. Only the trusted static base consumer receives Docker group authority.
Allocators receive selected-repo authority through private files, never env.
"""
import argparse
import fcntl
import grp
import json
import time
import os
from pathlib import Path
import stat
import subprocess

from stop_host_service import SERVICES


def private_fd(path):
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
    info=os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=10002 or info.st_mode&0o077 or info.st_nlink!=1:
        os.close(fd);raise ValueError('existing private runtime file required')
    return fd


def start(runtime,state,service):
    runtime,state=Path(runtime),Path(state)
    if os.geteuid()!=0 or service not in ('static-daemon','fixture-allocator','static-allocator','dynamic-allocator'):raise ValueError('fixed trusted root launcher required')
    for path in (runtime,state):
        if not path.is_absolute() or any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('fixed non-symlink paths required')
    info=runtime.stat()
    if info.st_uid!=0 or info.st_mode&0o022:raise ValueError('root-owned runtime required')
    info=state.stat()
    if info.st_uid!=10002 or info.st_mode&0o077:raise ValueError('private analysis-owner state required')
    code=runtime/'host-code'/SERVICES[service]
    if code.is_symlink() or not code.is_file() or code.stat().st_uid!=0 or code.stat().st_mode&0o022:raise ValueError('immutable trusted copied source required')
    command=['/usr/bin/python3',str(code),'--state-dir',str(state)]
    group=10002;home=runtime
    if service=='static-daemon':group=grp.getgrnam('docker').gr_gid
    else:
        home=runtime/service
        if home.is_symlink() or home.stat().st_uid!=10002 or home.stat().st_mode&0o077:raise ValueError('private allocator configuration required')
        command+=['--policy',str(home/'policy.json'),'--pat-file',str(home/'pat'),'--worker-master-file',str(home/'master')]
    pidfd=private_fd(runtime/(service+'.pid'));logfd=None;process=None
    try:
        fcntl.flock(pidfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if os.read(pidfd,33).strip():raise ValueError('existing daemon identity requires explicit shutdown/reconciliation')
        logfd=private_fd(runtime/(service+'.log'));os.lseek(logfd,0,os.SEEK_END)
        process=subprocess.Popen(command,cwd=runtime,stdin=subprocess.DEVNULL,stdout=logfd,stderr=logfd,
            env={'PATH':'/usr/bin:/bin','HOME':str(home),'LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','PYTHONUNBUFFERED':'1'},
            user=10002,group=group,extra_groups=[],umask=0o077,start_new_session=True,close_fds=True)
        os.lseek(pidfd,0,os.SEEK_SET);os.ftruncate(pidfd,0);os.write(pidfd,(str(process.pid)+'\n').encode());os.fsync(pidfd)
        time.sleep(2)
        if process.poll() is not None:
            # Never publish raw daemon logs: only an exact bounded diagnostic schema.
            os.lseek(logfd,0,os.SEEK_SET)
            for line in os.read(logfd,16384).decode('utf-8','replace').splitlines():
                if not line.startswith('ALLOCATOR_DIAG '):continue
                try:
                    info=json.loads(line.removeprefix('ALLOCATOR_DIAG '))
                    if (set(info)=={'phase','category','errno'} and info['phase'] in ('arguments','policy-and-credentials','evidence-open','allocator-initialize','service-lease')
                            and info['category'] in ('ValueError','PermissionError','OperationalError','FileNotFoundError','Rejected','KeyError','ModuleNotFoundError')
                            and (info['errno'] is None or type(info['errno']) is int)):
                        print('::notice title=Trusted allocator startup::'+json.dumps(info,sort_keys=True),flush=True)
                except (ValueError,TypeError):pass
            raise ValueError('trusted daemon exited during launch; no restart')
        return {'started':True,'ready_implied':False}
    except Exception:
        if process is not None and process.poll() is None:process.terminate()
        raise
    finally:
        if logfd is not None:os.close(logfd)
        os.close(pidfd)


def main():
    parser=argparse.ArgumentParser()
    for name in ('runtime-dir','state-dir'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--service',choices=('static-daemon','fixture-allocator','static-allocator','dynamic-allocator'),required=True)
    args=parser.parse_args();os.umask(0o077);start(args.runtime_dir,args.state_dir,args.service)
    print('Trusted daemon launch requested with isolated environment; readiness is not established')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Trusted daemon launch rejected; no shell fallback or automatic restart') from None
