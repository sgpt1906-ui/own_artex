"""Fixed benign bytes through the real Windows dynamic executor, no network.

Invoked only by the medium-token self-check. Local fixture transport does not
prove a tailnet gateway, authenticated allocation, submitted malware or isolation.
No caller-selected binary, command, config or remote destination is accepted.
"""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import time
import uuid

from dynamic_worker_client import DynamicRemote
from remote_dynamic_worker import Runtime


class OwnedBytesTransport:
    profile='windows-host'
    source_sha='0'*40
    boundary_review=hashlib.sha256(b'fixed-owned-executor-test-not-admission').hexdigest()
    download_sample=DynamicRemote.download_sample

    def __init__(self,raw):
        self.sid=str(uuid.uuid4());self.raw=raw;self.blobs={}
        self.sample={'sample_id':str(uuid.uuid4()),'length':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}

    def request(self,action,value=None,*,raw=None,kind=None):
        if action=='read':
            offset=value['offset'];chunk=self.raw[offset:offset+256*1024]
            return {'offset':offset,'length':len(self.raw),'sha256':self.sample['sha256'],
                    'base64':base64.b64encode(chunk).decode()}
        if action!='blob' or kind not in ('screenshot','log','ui-tree','file','manifest','report') or not isinstance(raw,bytes) or len(raw)>32*1024**2:
            raise ValueError('fixed local fixture transport only')
        if len(self.blobs)>=128 or sum(len(row[1]) for row in self.blobs.values())+len(raw)>128*1024**2:
            raise ValueError('owned fixture evidence budget exceeded')
        metadata={'blob_id':str(uuid.uuid4()),'kind':kind,'length':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
        self.blobs[metadata['blob_id']]=(kind,raw)
        return metadata


def verify(root):
    root=Path(root)
    compiler=Path(os.environ['WINDIR'])/'Microsoft.NET'/'Framework64'/'v4.0.30319'/'csc.exe'
    source=Path(__file__).with_name('fixtures')/'windows_owned_fixture.cs'
    executable=root/'owned-source.exe'
    result=subprocess.run([str(compiler),'/nologo','/target:winexe','/reference:System.Drawing.dll',
                           '/reference:System.Windows.Forms.dll','/out:'+str(executable),str(source)],
                          stdin=subprocess.DEVNULL,capture_output=True,timeout=45)
    if result.returncode or not executable.is_file():raise ValueError('fixed dynamic fixture compilation failed')
    transport=OwnedBytesTransport(executable.read_bytes())
    work=root/'dynamic-worker';work.mkdir()
    runtime=Runtime(transport,work,{'sample':transport.sample})
    try:
        for method in ('prepare','launch','observe','screen','logs','files','stop'):
            print('::notice title=Owned Windows executor phase::'+method,flush=True)
            if method=='observe':time.sleep(1)
            observation,artifacts=runtime.execute({'operation_id':str(uuid.uuid4()),'method':'dynamic.'+method,'params':{}})
            for artifact in artifacts:
                kind,raw=transport.blobs[artifact['blob_id']]
                if artifact['kind']!=kind or artifact['sha256']!=hashlib.sha256(raw).hexdigest():
                    raise ValueError('owned executor evidence identity failed')
            if method=='files' and not observation.get('exported_files'):
                raise ValueError('owned executor workspace export absent')
        kinds={kind for kind,raw in transport.blobs.values()}
        if not {'screenshot','log','file'}<=kinds:raise ValueError('owned executor evidence kinds missing')
        if not any(b'counter=' in raw for kind,raw in transport.blobs.values() if kind=='log'):
            raise ValueError('owned executor actual process stdout absent')
        if runtime.launched:raise ValueError('owned executor stop state not applied')
    finally:runtime.close()
    print('PASS: fixed benign EXE bytes traversed actual dynamic executor ingress, stage/launch, UI, live captures, stdout, workspace export and stop under the medium-token job. Local transport only; not remote submitted-file or isolation proof.',flush=True)
