#!/usr/bin/env python3
"""Trusted-host opt-in static toolbox queue consumer. BUILD ONLY / UNVERIFIED.

Docker authority belongs only to this host process, never to ARTEX/controller.
Requires a reviewed local immutable image ID. Native/decompiler-heavy jobs are
not silently installed or run on the live controller by this daemon.
"""
import argparse
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import uuid

from evidence_store import EvidenceStore
from quarantine import Store
from static_runner import bounded_output
from static_tool_jobs import ToolJobs
from trusted_services import Lease


def execute(store,samples,job,image,cancel=None):
    metadata,path=samples.item(job['sample_id']);name='artex-toolbox-'+str(uuid.uuid4())
    args=['docker','run','--rm','--name',name,'--network','none','--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges:true','--user',str(os.getuid())+':'+str(os.getgid()),
        '--pids-limit','64','--memory','2g','--cpus','2','--ulimit','nofile=128:128','--ulimit','cpu=120:120',
        '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=64m','-v',str(path)+':/input/payload:ro',image,job['tool']]
    process=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        raw=bounded_output(process,limit=2*1024**2,timeout=150,cancel=cancel);value=json.loads(raw)
        if not isinstance(value,dict) or set(value)!={'schema_version','tool','tool_version','sha256','length','result','scope'}:
            raise ValueError('static toolbox result shape')
        if value['schema_version']!=1 or value['tool']!=job['tool'] or value['sha256']!=metadata['sha256'] or value['length']!=metadata['length']:
            raise ValueError('static toolbox result identity')
        if value['scope'].get('sample_execution') is not False or value['scope'].get('full_analysis_complete') is not False:
            raise ValueError('static toolbox result scope')
        value['provenance']={'worker_image_id':image,'job_id':job['job_id'],'sample_id':job['sample_id'],'untrusted':True}
        raw=json.dumps(value,sort_keys=True,allow_nan=False).encode()
        return store.put_blob(job['session_id'],'report',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
    finally:
        if process.poll() is None:process.kill();process.wait(timeout=10)
        process.stdout.close()
        subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=30)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--state-dir',required=True)
    parser.add_argument('--reviewed-image-id',required=True);args=parser.parse_args();os.umask(0o077)
    if os.getuid()==0:raise ValueError('unprivileged trusted host queue owner required')
    if not re.fullmatch('sha256:[0-9a-f]{64}',args.reviewed_image_id):raise ValueError('reviewed local immutable toolbox image ID required')
    lock=os.open(Path(args.state_dir)/'.toolbox-daemon.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    store=EvidenceStore(Path(args.state_dir)/'evidence');samples=Store(Path(args.state_dir)/'samples');jobs=ToolJobs(store,recover=True)
    lease=Lease(store,'static-toolbox',['pefile','lief','yara','disassemble']).start()
    stop=threading.Event()
    for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda *_:stop.set())
    try:
        while not stop.is_set():
            jobs.reconcile();job=jobs.claim()
            if not job:stop.wait(2);continue
            try:
                artifact=execute(store,samples,job,args.reviewed_image_id,cancel=stop)
                jobs.finish(job['session_id'],job['job_id'],artifact['blob_id'])
            except Exception:
                try:jobs.finish(job['session_id'],job['job_id'],error='worker_failed')
                except Exception:pass  # Preserve ambiguity; never silently requeue.
    finally:lease.close();store.db.close();os.close(lock)

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Trusted toolbox consumer unavailable; no host/native fallback attempted') from None
