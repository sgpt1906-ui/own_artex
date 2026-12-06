#!/usr/bin/env python3
"""GitHub-hosted private single-job static toolbox worker. BUILD ONLY.

Fetches one job-scoped payload after actual allocation requirements, then mounts
only that file into a reviewed immutable no-network parser container. No PAT,
Drive authority or worker credential is mounted into that container.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import urllib.request
import uuid

from client import NoRedirect
from preflight import probe,requirements
from prepare_allocated_worker import private_origin
from quarantine import opaque
from static_runner import bounded_output
from static_scheduler import IMAGE

class Remote:
    def __init__(self,path):
        path=Path(path)
        if path.is_symlink() or path.stat().st_mode&0o077:raise ValueError('private static worker configuration required')
        value=json.loads(path.read_text())
        if set(value)!={'origin','job_id','token','image_ref'}:raise ValueError('exact private static worker configuration required')
        self.origin=private_origin(value['origin']);self.job=opaque(value['job_id']);self.token=value['token'];self.image=value['image_ref']
        if not isinstance(self.token,str) or len(self.token)<40 or any(c.isspace() for c in self.token) or not IMAGE.fullmatch(self.image):
            raise ValueError('private job token and reviewed immutable image required')
        self.http=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())

    def call(self,action,body):
        if action not in ('describe','read','heartbeat','complete','fail'):raise ValueError('fixed static worker action required')
        request=urllib.request.Request(self.origin+'/v1/tool-worker/'+self.job+'/'+action,
            json.dumps(body,allow_nan=False).encode(),{'Authorization':'Bearer '+self.token,'Content-Type':'application/json'},method='POST')
        with self.http.open(request,timeout=40) as response:
            raw=response.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError('private static worker response capacity')
            return json.loads(raw)


def run_container(path,tool,image_ref,job_id,sample_id,cancel):
    identity=subprocess.run(['docker','image','inspect',image_ref,'--format','{{.Id}}'],capture_output=True,check=True,timeout=30).stdout.decode().strip()
    if not re.fullmatch('sha256:[0-9a-f]{64}',identity):raise ValueError('local reviewed static image identity unavailable')
    name='artex-remote-static-'+str(uuid.uuid4())
    args=['docker','run','--rm','--name',name,'--network','none','--read-only','--cap-drop','ALL',
        '--security-opt','no-new-privileges:true','--user',str(os.getuid())+':'+str(os.getgid()),
        '--pids-limit','64','--memory','2g','--cpus','2','--ulimit','nofile=128:128','--ulimit','cpu=120:120',
        '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=64m','-v',str(path)+':/input/payload:ro',identity,tool]
    process=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        raw=bounded_output(process,limit=2*1024**2,timeout=150,cancel=cancel);value=json.loads(raw)
        if not isinstance(value,dict) or value.get('tool')!=tool or value.get('scope',{}).get('sample_execution') is not False:
            raise ValueError('static toolbox output unavailable')
        value['provenance']={'worker_image_ref':image_ref,'worker_image_id':identity,'job_id':job_id,'sample_id':sample_id,'untrusted':True}
        return value
    finally:
        if process.poll() is None:process.kill();process.wait(timeout=10)
        process.stdout.close();subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=30)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--config',required=True);parser.add_argument('--state-dir',required=True)
    args=parser.parse_args();os.umask(0o077)
    if os.getuid()==0:raise ValueError('unprivileged trusted worker owner required')
    root=Path(args.state_dir)
    if not root.is_absolute() or root.exists() or any(p.is_symlink() for p in root.parents):raise ValueError('fresh private worker state required')
    root.mkdir(mode=0o700)
    resources=probe(root)
    if requirements('static-toolbox-preflight',resources):raise ValueError('actual static allocation requirements failed before ingress')
    remote=Remote(args.config);description=remote.call('describe',{})
    if description.get('stop'):return
    tool=description.get('tool')
    if tool not in ('pefile','lief','yara','disassemble'):raise ValueError('fixed static tool unavailable')
    metadata=description['sample'];sample_id=opaque(metadata['sample_id']);length=metadata['length'];expected=metadata['sha256']
    if type(length) is not int or not 0<=length<=512*1024**2 or not re.fullmatch('[0-9a-f]{64}',expected):raise ValueError('bounded private sample metadata required')
    if description.get('image_ref')!=remote.image:raise ValueError('static worker image differs from reserved policy')
    payload=root/'payload';offset=0;digest=hashlib.sha256();stop=threading.Event();completion_sent=False
    def heartbeat():
        while not stop.wait(15):
            try:
                if remote.call('heartbeat',{}).get('stop'):stop.set()
            except Exception:stop.set()
    thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
    try:
        if remote.call('heartbeat',{}).get('stop'):return
        with payload.open('xb') as output:
            while offset<length:
                if stop.is_set():raise ValueError('static worker cancellation/transport loss')
                value=remote.call('read',{'offset':offset});raw=base64.b64decode(value['base64'],validate=True)
                if value.get('offset')!=offset or value.get('length')!=length or value.get('sha256')!=expected or not raw or len(raw)>256*1024 or offset+len(raw)>length:
                    raise ValueError('static ingress integrity mismatch')
                output.write(raw);digest.update(raw);offset+=len(raw)
            output.flush();os.fsync(output.fileno())
        payload.chmod(0o400)
        if digest.hexdigest()!=expected:raise ValueError('static ingress digest mismatch')
        if stop.is_set() or remote.call('heartbeat',{}).get('stop'):return
        report=run_container(payload,tool,remote.image,remote.job,sample_id,stop)
        if report.get('sha256')!=expected or report.get('length')!=length:raise ValueError('static report does not match ingress bytes')
        completion_sent=True;remote.call('complete',{'report':report})
        print('Private static tool job report accepted; no sample execution or public evidence publication')
    except Exception:
        if not completion_sent:
            try:remote.call('fail',{'category':'worker_failed'})
            except Exception:pass
        raise ValueError('private static job outcome unavailable; no redispatch') from None
    finally:
        stop.set();thread.join(timeout=45);payload.unlink(missing_ok=True)

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Private static worker failed; identities and untrusted output withheld') from None
