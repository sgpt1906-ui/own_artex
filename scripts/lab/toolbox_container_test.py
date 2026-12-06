#!/usr/bin/env python3
"""Real restricted Docker parsers + scoped HTTP worker. Generated inert fixture only.

No sample execution, Tailscale/PAT/Drive/master provisioning or public artifacts.
Loopback/image-name policy mocks apply only inside this test process; production
origin/digest admission is not weakened. Run as the hosted runner's normal UID.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import tempfile
import threading
from unittest.mock import patch
import uuid

from session_controller import Controller,handler
from static_scheduler import StaticAllocator
from transport import BoundedServer
from tool_worker_protocol import token
import remote_static_worker

IMAGE='artex-lab-toolbox:test'
MASTER='fixture-only-not-a-real-secret-'+'f'*64


def fixture_pe():
    raw=bytearray(1024);raw[:2]=b'MZ';struct.pack_into('<I',raw,0x3c,128);raw[128:132]=b'PE\0\0'
    struct.pack_into('<HHIIIHH',raw,132,0x8664,1,0,0,0,240,0x22)
    optional=152;struct.pack_into('<H',raw,optional,0x20b)
    struct.pack_into('<I',raw,optional+4,512);struct.pack_into('<I',raw,optional+16,0x1000)
    struct.pack_into('<Q',raw,optional+24,0x140000000);struct.pack_into('<II',raw,optional+32,4096,512)
    struct.pack_into('<HH',raw,optional+40,6,0);struct.pack_into('<HH',raw,optional+48,6,0)
    struct.pack_into('<II',raw,optional+56,8192,512);struct.pack_into('<HH',raw,optional+68,3,0x8160)
    struct.pack_into('<QQQQ',raw,optional+72,1024*1024,4096,1024*1024,4096);struct.pack_into('<I',raw,optional+108,16)
    struct.pack_into('<8sIIIIIIHHI',raw,optional+240,b'.text\0\0\0',512,4096,512,512,0,0,0,0,0x60000020)
    raw[512:513]=b'\xc3';raw[528:565]=b'HARMLESS STATIC FIXTURE http://invalid/'
    return bytes(raw)

class NoDispatch:
    repository='fixture/fixture';ref='fixture'
    def _request(self,*_):return 204,None


def main():
    if os.getuid()==0:raise ValueError('run test as ordinary hosted-runner user')
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='artex-static-tool-proof-') as directory:
        root=Path(directory);workspace=root/'workspace';workspace.mkdir();payload=workspace/'fixture';payload.write_bytes(fixture_pe())
        controller=Controller(root/'state',workspace);store=controller.evidence
        sample=controller.samples.import_file(workspace,'fixture');sid=store.create(str(uuid.uuid4()),'static',sample['sample_id'])['session_id']
        allocator=StaticAllocator(store,NoDispatch(),MASTER,{'image_ref':IMAGE,'expected_sha':'a'*40,'worker_ttl_seconds':600})
        server=BoundedServer(('127.0.0.1',0),handler(controller,{'caller_token':'caller-fixture-'+'z'*60,'workers':{}}))
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            for tool in ('pefile','lief','yara','disassemble'):
                job=str(uuid.uuid4());controller.tool_jobs.enqueue(sid,job,tool);allocator.reserve(job)
                config=root/(job+'.json');config.write_text(json.dumps({'origin':'http://127.0.0.1:'+str(server.server_port),'job_id':job,'token':token(MASTER,job),'image_ref':IMAGE}));config.chmod(0o600)
                with patch.object(remote_static_worker,'private_origin',lambda value:value),patch.object(remote_static_worker,'IMAGE',re.compile(re.escape(IMAGE))),patch.object(sys,'argv',['remote-static-test','--config',str(config),'--state-dir',str(root/('worker-'+job))]):
                    remote_static_worker.main()
                result=controller.tool_jobs.get(sid,job)
                if result['state']!='succeeded' or not result['blob_id']:raise ValueError('real parser result not accepted')
                metadata,path=store.blob(sid,result['blob_id']);value=json.loads(path.read_bytes())
                if value['sha256']!=sample['sha256'] or value['scope']['sample_execution'] is not False or hashlib.sha256(path.read_bytes()).hexdigest()!=metadata['sha256']:
                    raise ValueError('real parser identity/scope mismatch')
                if (root/('worker-'+job)/'payload').exists():raise ValueError('worker payload cleanup missing')
            report=controller.findings.report(sid,str(uuid.uuid4()))
            value=json.loads(store.blob(sid,report['blob_id'])[1].read_bytes())
            if len(value['supplemental_tools'])!=4 or value['scope']['full_analysis_complete'] is not False:raise ValueError('integrated report scope mismatch')
            print('PASS: four real restricted parser containers, scoped HTTP ingress/heartbeat/report, image-ID provenance, payload cleanup and immutable aggregate report; no sample execution')
        finally:server.shutdown();server.server_close();thread.join(timeout=10);store.db.close()

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('::error title=Static toolbox proof::'+type(exc).__name__+'; fixture-only failure, no production promotion')
        raise SystemExit(1) from None
