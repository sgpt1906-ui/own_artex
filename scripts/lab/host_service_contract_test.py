#!/usr/bin/env python3
"""Real UID drop, clean environment and pidfd stop using inert fixture daemon.

No Docker, secrets, network, allocation API or production host service invoked.
Requires root only to exercise the launcher's actual fixed UID boundary.
"""
import json
import os
from pathlib import Path
import tempfile
import time

from start_host_service import start
from stop_host_service import stop


def owned(path,uid,mode,content=None):
    if content is None:path.mkdir(mode=mode)
    else:path.write_text(content)
    os.chown(path,uid,uid);path.chmod(mode)
    return path


def main():
    if os.geteuid()!=0:raise ValueError('root-only hosted fixture check')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='artex-host-launch-contract-') as directory:
        root=Path(directory);root.chmod(0o711)
        runtime=owned(root/'runtime',0,0o711);state=owned(root/'state',10002,0o700)
        code=owned(runtime/'host-code',0,0o755)
        owned(code/'analysis_scheduler.py',0,0o644,"""import json,os,pathlib,signal,sys,time
state=pathlib.Path(sys.argv[sys.argv.index('--state-dir')+1])
assert 'TEST_INHERITED_AUTHORITY' not in os.environ
assert set(os.environ)<=set(('PATH','HOME','LANG','PYTHONDONTWRITEBYTECODE','PYTHONUNBUFFERED','LC_CTYPE'))
assert os.getuid()==10002 and os.getgroups()==[]
assert os.umask(0o077)==0o077
(state/'ready').write_text(json.dumps({'uid':os.getuid(),'groups':os.getgroups()}))
signal.signal(signal.SIGTERM,lambda *_:sys.exit(0))
while True:time.sleep(.1)
""")
        home=owned(runtime/'fixture-allocator',10002,0o700)
        for name in ('policy.json','pat','master'):owned(home/name,10002,0o600,'fixture-only')
        for suffix in ('pid','log'):owned(runtime/('fixture-allocator.'+suffix),10002,0o600,'')
        os.environ['TEST_INHERITED_AUTHORITY']='synthetic-never-inherit'
        try:
            value=start(runtime,state,'fixture-allocator');assert value=={'started':True,'ready_implied':False}
            deadline=time.monotonic()+10
            while not (state/'ready').exists() and time.monotonic()<deadline:time.sleep(.05)
            assert json.loads((state/'ready').read_text())=={'uid':10002,'groups':[]}
            try:start(runtime,state,'fixture-allocator')
            except ValueError:pass
            else:raise ValueError('duplicate daemon unexpectedly launched')
            assert stop(runtime,'fixture-allocator',5)
            # A stale nonempty PID is not silently trusted or restarted.
            try:start(runtime,state,'fixture-allocator')
            except ValueError:pass
            else:raise ValueError('stale identity unexpectedly restarted')
        finally:
            os.environ.pop('TEST_INHERITED_AUTHORITY',None)
            stop(runtime,'fixture-allocator',1)
        print('PASS: actual fixed UID drop, empty supplementary groups, private umask, clean environment, duplicate/stale-start rejection and pidfd-scoped graceful stop; fixture only')

if __name__=='__main__':main()
