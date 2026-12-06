#!/usr/bin/env python3
"""Trusted-host Docker adapter. Not an agent shell, HTTP service or MCP tool.

Mounts one private payload read-only; forwards no host credentials/environment.
Output is private untrusted evidence and is never printed by this adapter.
"""
import json
import os
import selectors
import subprocess
import time
import uuid

IMAGE = 'artex-lab-static:test'
MAX_OUTPUT = 2*1024**2


def bounded_output(process,limit=MAX_OUTPUT,timeout=120,cancel=None):
    deadline = time.monotonic()+timeout
    data = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout,selectors.EVENT_READ)
        while selector.get_map():
            if cancel is not None and cancel.is_set():raise ValueError('static worker cancelled')
            remaining = deadline-time.monotonic()
            if remaining <= 0: raise TimeoutError('static triage deadline')
            for key,_ in selector.select(min(remaining,1)):
                chunk = os.read(key.fileobj.fileno(),65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                if len(data)+len(chunk)>limit: raise ValueError('static output capacity exceeded')
                data.extend(chunk)
        status = process.wait(timeout=max(0.01,deadline-time.monotonic()))
    if status != 0: raise ValueError('static worker failed')
    return bytes(data)


def sandbox_args(name,path,image=IMAGE):
    return ['docker','run','--rm','--name',name,'--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges:true','--user',str(os.getuid())+':'+str(os.getgid()),
            '--pids-limit','32','--memory','256m','--cpus','1','--ulimit','nofile=64:64','--ulimit','cpu=60:60',
            '--tmpfs','/tmp:rw,noexec,nosuid,nodev,size=16m',
            '-v',str(path)+':/input/payload:ro',image]


def analyze_stored(store,sample_id,cancel=None):
    if os.getuid() == 0:
        raise ValueError('static host adapter requires an unprivileged controller UID')
    metadata,path = store.item(sample_id)
    image = subprocess.run(['docker','image','inspect',IMAGE,'--format','{{.Id}}'],
                           check=True,capture_output=True,timeout=20).stdout.decode().strip()
    if not image.startswith('sha256:') or len(image) != 71: raise ValueError('invalid static image identity')
    name = 'artex-static-'+str(uuid.uuid4())
    args = sandbox_args(name,path,image)
    process = subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        raw = bounded_output(process,cancel=cancel)
        result = json.loads(raw)
        expected = {'schema_version','tool','tool_version','length','sha256','content','strings','scope'}
        if not isinstance(result,dict) or set(result) != expected or result.get('schema_version') != 1:
            raise ValueError('invalid static result schema')
        if result.get('length') != metadata['length'] or result.get('sha256') != metadata['sha256']:
            raise ValueError('static result does not match imported bytes')
        if result.get('scope',{}).get('sample_execution') is not False or result['scope'].get('full_analysis_complete') is not False:
            raise ValueError('static result scope mismatch')
        result['provenance'] = {'worker_image_id':image,'sample_id':sample_id,'untrusted_evidence':True}
        return result
    finally:
        if process.poll() is None:
            process.kill(); process.wait(timeout=5)
        process.stdout.close()
        subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=30)
