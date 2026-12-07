#!/usr/bin/env python3
"""Trusted Windows bootstrap: fixed worker under a filtered medium token.

Direct native runner execution, NOT a VM/sandbox or credential-free host. No
password/account creation or security-policy bypass. Only a fixed worker script
and private config path are accepted. A kill-on-close job tracks descendants;
that is process-lifetime control, not malware containment or cleanup attestation.
Requires the operator-installed pinned pywin32 package on the hosted runner.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import traceback


PHASE="startup"

def launch(config=None,*,self_check=False):
    global PHASE
    PHASE="imports"
    if os.name!='nt':raise ValueError('Windows hosted bootstrap required')
    import win32api
    import win32con
    import win32event
    import win32job
    import win32process
    import win32security
    if self_check:
        if config is not None:raise ValueError('self-check accepts no worker authority')
    else:
        config=Path(config)
        if not config.is_absolute() or not config.is_file() or any(p.is_symlink() for p in (config,*config.parents)):
            raise ValueError('fixed private worker config required')
    script=Path(__file__).with_name('windows_restricted_probe.py' if self_check else 'remote_dynamic_worker.py').resolve()
    if not script.is_file():raise ValueError('fixed reviewed dynamic worker missing')
    PHASE="open-token"
    original=win32security.OpenProcessToken(win32api.GetCurrentProcess(),win32con.TOKEN_ALL_ACCESS)
    restricted=None;job=None;process=None;thread=None
    try:
        # DISABLE_MAX_PRIVILEGE | LUA_TOKEN. The child also independently refuses
        # administrative execution before accepting any submitted-file ingress.
        PHASE="filter-token"
        restricted=win32security.CreateRestrictedToken(original,0x1|0x4,[],[],[])
        integrity=win32security.ConvertStringSidToSid('S-1-16-8192')
        PHASE="set-integrity"
        win32security.SetTokenInformation(restricted,win32security.TokenIntegrityLevel,(integrity,0x20))
        PHASE="verify-token"
        observed,_=win32security.GetTokenInformation(restricted,win32security.TokenIntegrityLevel)
        if (win32security.ConvertSidToStringSid(observed)!='S-1-16-8192'
                or win32security.GetTokenInformation(restricted,win32security.TokenElevation)):
            raise ValueError('filtered token integrity/elevation requirements not met')
        # The restricted child must be able to duplicate its own pipe/process
        # handles. An elevated creator's default DACL may grant only the now
        # disabled Administrators SID. Scope new object access to this user and
        # SYSTEM instead; never grant Everyone/Users or enable admin privileges.
        PHASE='private-default-dacl'
        user,_=win32security.GetTokenInformation(restricted,win32security.TokenUser)
        default_dacl=win32security.ACL()
        for principal in (user,win32security.ConvertStringSidToSid('S-1-5-18')):
            default_dacl.AddAccessAllowedAce(win32security.ACL_REVISION,win32con.GENERIC_ALL,principal)
        win32security.SetTokenInformation(restricted,win32security.TokenDefaultDacl,default_dacl)
        names=('SystemRoot','WINDIR','TEMP','TMP','USERPROFILE','LOCALAPPDATA','APPDATA','PATH','OS','COMSPEC','PROCESSOR_ARCHITECTURE')
        environment={name:os.environ[name] for name in names if name in os.environ}
        # PowerShell needs executable suffix classification even in a stripped
        # environment. Without PATHEXT an explicit .exe may be shell-opened
        # instead of run, leaving LASTEXITCODE unset. Do not inherit user hooks.
        environment['PATHEXT']='.COM;.EXE;.BAT;.CMD'
        arguments=[sys.executable,str(script)]
        if not self_check:arguments+=['--config',str(config),'--seconds','18000']
        command=subprocess.list2cmdline(arguments)
        startup=win32process.STARTUPINFO();startup.lpDesktop='winsta0\\default'
        PHASE="create-job"
        # pywin32 b311's WCHAR* lpName binding rejects None (its typemap
        # explicitly uses allowNone=False). Empty Unicode requests an unnamed
        # Windows job without introducing a predictable shared object name.
        job=win32job.CreateJobObject(None,'')
        PHASE='query-job'
        limits=win32job.QueryInformationJobObject(job,win32job.JobObjectExtendedLimitInformation)
        PHASE='job-flags'
        limits['BasicLimitInformation']['LimitFlags'] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        PHASE='set-job'
        win32job.SetInformationJobObject(job,win32job.JobObjectExtendedLimitInformation,limits)
        # Suspend until the job lifetime boundary is installed: no payload or
        # child process may start in a pre-assignment window.
        PHASE="create-child"
        process,thread,_,_=win32process.CreateProcessAsUser(restricted,None,command,None,None,False,
            win32con.CREATE_SUSPENDED|win32con.CREATE_UNICODE_ENVIRONMENT,environment,str(script.parent),startup)
        PHASE="assign-job"
        win32job.AssignProcessToJobObject(job,process)
        PHASE="resume-child"
        win32process.ResumeThread(thread)
        result=win32event.WaitForSingleObject(process,(240 if self_check else 18500)*1000)
        if result!=win32con.WAIT_OBJECT_0:
            win32job.TerminateJobObject(job,1)
            raise ValueError('fixed worker deadline exceeded')
        return win32process.GetExitCodeProcess(process)
    finally:
        if process is not None:
            try:
                if win32process.GetExitCodeProcess(process)==259:
                    win32process.TerminateProcess(process,1)
            except Exception:
                pass
        # Close job first: remaining descendants cannot outlive this bootstrap
        # merely because the worker process exited before them.
        for handle in (job,thread,process,restricted,original):
            if handle is not None:handle.Close()


def main():
    parser=argparse.ArgumentParser()
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--config');group.add_argument('--self-check',action='store_true')
    args=parser.parse_args();return launch(args.config,self_check=args.self_check)


if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as exc:
        code=getattr(exc,'winerror',None)
        if type(code) is not int:code=0
        line=traceback.extract_tb(exc.__traceback__)[-1].lineno
        print('::error title=Windows ordinary-token bootstrap::phase='+PHASE+' type='+type(exc).__name__+' line='+str(line)+' winerror='+str(code)+'; no elevated fallback',flush=True)
        raise SystemExit('Restricted Windows worker bootstrap rejected; no admin, VM or shell fallback') from None
