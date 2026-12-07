#!/usr/bin/env python3
"""Fixed credential-free hosted probe, launched only by the token bootstrap.

No input path, session authority, network, submitted binary or policy fallback.
Runs the repository-owned fixture and real fixed desktop adapter under the same
medium token/job launch path as the worker. Not hostile-payload isolation proof.
"""
import ctypes
import hashlib
import os
from pathlib import Path
import subprocess
import shutil
import tempfile
import uuid
import traceback
import json


PHASE="child-token"

def main():
    global PHASE
    if os.name!='nt' or ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError('non-administrative Windows child required')
    import win32api
    import win32con
    import win32security
    token=win32security.OpenProcessToken(win32api.GetCurrentProcess(),win32con.TOKEN_QUERY)
    try:
        sid,_=win32security.GetTokenInformation(token,win32security.TokenIntegrityLevel)
        if (win32security.ConvertSidToStringSid(sid)!='S-1-16-8192'
                or win32security.GetTokenInformation(token,win32security.TokenElevation)):
            raise ValueError('actual child must be non-elevated medium integrity')
    finally:token.Close()
    # The owned fixture uses modern .NET hashing APIs; use installed PowerShell
    # 7, while WindowsHostProcess deliberately exercises its Windows PowerShell
    # 5.1 protocol agent separately below. No execution-policy change.
    powershell=shutil.which('pwsh.exe')
    if not powershell:raise ValueError('installed PowerShell 7 fixture runner required')
    fixture=Path(__file__).with_name('windows_owned_fixture_test.ps1')
    PHASE='owned-desktop'
    # A CreateProcessAsUser child is not guaranteed a console. Explicit pipes
    # give PowerShell valid standard handles; otherwise native invocation can
    # fail with StandardOutputEncoding/redirect mismatches before csc starts.
    result=subprocess.run([str(powershell),'-NoProfile','-NonInteractive','-File',str(fixture)],
                          stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=90)
    if len(result.stdout)+len(result.stderr)>65536:raise ValueError('bounded owned fixture diagnostics required')
    for line in result.stdout.splitlines():
        if line.startswith('::error title=Owned Windows desktop runtime::'):print(line,flush=True)
    if result.returncode:
        PHASE='owned-desktop-exit-'+str(result.returncode)
        raise ValueError('owned desktop fixture failed under medium token')
    PHASE='fixed-adapter'
    from windows_host_transport import WindowsHostProcess
    def diagnostic(value):
        print('::notice title=Windows fixed adapter diagnosis::'+json.dumps(value,sort_keys=True),flush=True)
    with tempfile.TemporaryDirectory(prefix='artex-medium-probe-') as directory:
        with WindowsHostProcess(Path(directory)/'agent',str(uuid.uuid4()),accept_unisolated_host=True,startup_diagnostic=diagnostic) as agent:
            agent.hello()
            PHASE='adapter-screen'
            record=agent.call('guest.screen',{},str(uuid.uuid4()))
            raw=agent.download(record['file_id'])
            if (record.get('kind')!='screenshot' or record.get('length')!=len(raw)
                    or record.get('sha256')!=hashlib.sha256(raw).hexdigest()
                    or not raw.startswith(b'\x89PNG\r\n\x1a\n')):
                raise ValueError('medium-token fixed adapter screenshot identity failed')
        PHASE='owned-executor'
        from windows_dynamic_fixture_probe import verify
        verify(Path(directory))
    print('PASS: actual child medium integrity/non-elevated; owned EXE, desktop, fixed host adapter and hash-verified screenshot under token/job bootstrap. No submitted execution or isolation proof.',flush=True)
    return 0


if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as exc:
        code=getattr(exc,'winerror',None)
        if type(code) is not int:code=0
        frame=traceback.extract_tb(exc.__traceback__)[-1]
        function=frame.name if frame.name in ('_make_inheritable','_get_handles','_execute_child','Popen','main','download','call','__init__') else 'other'
        print('::error title=Windows fixed runtime probe::phase='+PHASE+' type='+type(exc).__name__+' function='+function+' line='+str(frame.lineno)+' winerror='+str(code)+'; no submitted execution or fallback',flush=True)
        raise SystemExit(1) from None
