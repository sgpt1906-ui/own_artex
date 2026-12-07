#!/usr/bin/env python3
"""Fixed-action remote EXE/APK worker with session-scoped private evidence.

No PAT, Drive or provider authority. Android executes only inside the offline
namespace; Windows executes directly under an explicitly filtered host token.
Claim/completion transport failures stop the worker, never replay an action.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import tempfile
import threading
import time
import uuid

from dynamic_worker_client import DynamicRemote
from quarantine import opaque
from preflight import probe,requirements


def identity(sid,label):
    return str(uuid.UUID(bytes=hashlib.sha256((sid+':dynamic-worker-v1:'+label).encode()).digest()[:16],version=4))


class Runtime:
    def __init__(self,remote,root,description,sdk=None,java_home=None,stop=None):
        self.remote=remote;self.root=root;self.description=description;self.stop=stop or threading.Event()
        self.sdk=sdk;self.java_home=java_home;self.runtime=None
        self.prepared=None;self.process_id=None;self.launched=False;self.phase='idle'
        self.live_bytes=0;self.live_captures=0;self.live_hashes={};self.next_live=0
        self.payload=root/('payload.apk' if remote.profile in ('android-offline','android-network') else 'payload.exe')

    def publish(self,kind,raw):
        metadata=self.remote.request('blob',raw=raw,kind=kind)
        if (metadata.get('kind')!=kind or metadata.get('length')!=len(raw)
                or metadata.get('sha256')!=hashlib.sha256(raw).hexdigest()):
            raise ValueError('private artifact acknowledgement mismatch')
        opaque(metadata['blob_id']);return metadata

    def artifact(self,metadata):
        raw=self.runtime.download(opaque(metadata['file_id']))
        if len(raw)!=metadata.get('length') or hashlib.sha256(raw).hexdigest()!=metadata.get('sha256'):
            raise ValueError('runtime artifact hash mismatch')
        if metadata.get('kind')=='screenshot' and not raw.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ValueError('runtime screenshot not PNG')
        return self.publish(metadata['kind'],raw)

    def capture_live(self):
        # Only fixed read-only captures, on the serialized worker thread. No
        # background input, shell, side-effect retry or uncertain upload replay.
        if not self.launched or self.stop.is_set() or self.live_captures>=600 or self.live_bytes>=256*1024**2:return
        self.next_live=time.monotonic()+30;self.live_captures+=1
        for kind in ('screenshot','log'):
            if self.stop.is_set():return
            if self.remote.profile in ('android-offline','android-network'):
                method='android.screen' if kind=='screenshot' else 'android.logs'
                metadata=self.runtime.call(method,{})
            else:
                method='guest.screen' if kind=='screenshot' else 'guest.logs'
                params={} if kind=='screenshot' else {'process_id':self.process_id}
                self.phase='live-'+kind+'-call'
                metadata=self.runtime.call(method,params)
            self.phase='live-'+kind+'-download'
            raw=self.runtime.download(opaque(metadata['file_id']))
            self.phase='live-'+kind+'-validate'
            digest=hashlib.sha256(raw).hexdigest()
            if (metadata.get('kind')!=kind or metadata.get('length')!=len(raw) or metadata.get('sha256')!=digest
                    or (kind=='screenshot' and not raw.startswith(b'\x89PNG\r\n\x1a\n'))):
                raise ValueError('live capture identity rejected')
            if digest==self.live_hashes.get(kind):continue
            if self.live_bytes+len(raw)>256*1024**2:return
            self.phase='live-'+kind+'-publish'
            self.publish(kind,raw);self.live_hashes[kind]=digest;self.live_bytes+=len(raw)

    def execute(self,operation):
        if self.stop.is_set():raise ValueError('session stop observed; no new action')
        self.phase='validate'
        method=operation['method'];params=operation['params'];opid=opaque(operation['operation_id']);captured=[]
        # Validate fixed semantics independently of the controller. A compromised
        # control response must not turn into an arbitrary host command.
        from dynamic_sessions import arguments
        arguments(method,params,self.remote.profile)
        if method=='dynamic.prepare':
            if self.runtime is not None:raise ValueError('runtime already prepared; no duplicate ingress')
            self.phase='download-sample'
            self.remote.download_sample(self.description['sample'],self.payload)
            if self.remote.profile in ('android-offline','android-network'):
                from android_isolated_client import IsolatedAndroid
                code=self.root/'code';code.mkdir(mode=0o700)
                for name in ('android_isolated_runtime.py','guest_protocol.py','preflight.py'):
                    source=Path(__file__).with_name(name)
                    if source.is_symlink():raise ValueError('fixed reviewed source required')
                    shutil.copyfile(source,code/name)
                work=self.root/'emulator';work.mkdir(mode=0o700)
                policy=self.root/'policy.json'
                policy.write_text(json.dumps({'version':1,'enabled':True,'package':'auto','api_level':35,
                    'image':'system-images;android-35;default;x86_64',
                    'payload_sha256':self.description['sample']['sha256'],'source_sha':self.remote.source_sha,
                    'boundary_review':self.remote.boundary_review,**({'network_mode':'host'} if self.remote.profile=='android-network' else {})}));policy.chmod(0o600)
                self.phase='android-boot'
                def startup_diagnostic(value):
                    print('::notice title=Android worker startup::'+json.dumps(value,sort_keys=True),flush=True)
                self.runtime=IsolatedAndroid(self.sdk,str(work),str(code),str(policy),str(self.payload),self.java_home,startup_diagnostic=startup_diagnostic,stop_event=self.stop,network=self.remote.profile=='android-network')
                if self.stop.is_set():raise ValueError('stop observed after emulator boot; APK not installed')
                self.phase='android-install'
                result=self.runtime.call('android.prepare',{},opid)
                if result.get('installed') is not True or result.get('executed') is not False:
                    raise ValueError('APK installation not acknowledged')
                self.prepared=True
            else:
                from windows_host_transport import WindowsHostProcess
                self.phase='windows-agent'
                def windows_diagnostic(value):
                    print('::notice title=Windows worker protocol::'+json.dumps(value,sort_keys=True),flush=True)
                self.runtime=WindowsHostProcess(self.root/'agent',self.remote.sid,accept_unisolated_host=True,stop_event=self.stop,startup_diagnostic=windows_diagnostic)
                count=(self.description['sample']['length']+65535)//65536+2
                operations=[identity(opid,'transfer:'+str(index)) for index in range(count)]
                if self.stop.is_set():raise ValueError('stop observed before EXE staging')
                self.phase='windows-stage'
                result=self.runtime.stage_sample(self.payload,self.description['sample']['sha256'],operations)
                self.prepared=opaque(result['sample_id'])
            return {'prepared':True,'sample_execution_observed':False},[]
        self.phase=method
        if self.runtime is None or self.prepared is None:raise ValueError('explicit preparation required')
        if self.remote.profile in ('android-offline','android-network'):
            mapping={'dynamic.launch':'android.launch','dynamic.observe':'android.observe','dynamic.screen':'android.screen',
                     'dynamic.logs':'android.logs','dynamic.stop':'android.force_stop','dynamic.tap':'android.tap',
                     'dynamic.text':'android.text','dynamic.key':'android.key'}
            target=mapping[method]
            if method in ('dynamic.observe','dynamic.screen','dynamic.logs'):
                from android_isolated_client import AndroidObservationUnavailable
                deadline=time.monotonic()+60
                while True:
                    try:result=self.runtime.call(target,params);break
                    except AndroidObservationUnavailable:
                        if time.monotonic()>=deadline:raise
                        time.sleep(2)
            else:result=self.runtime.call(target,params,opid)
        else:
            if method=='dynamic.launch':
                result=self.runtime.call('guest.sample.launch',{'sample_id':self.prepared},opid)
                self.process_id=opaque(result['process_id'])
            elif method=='dynamic.screen':result=self.runtime.call('guest.screen',{},opid)
            elif method=='dynamic.files':
                result=self.runtime.call('guest.files',{},opid)
                files=result.get('files')
                if not isinstance(files,list) or len(files)>1000:raise ValueError('bounded workspace file manifest required')
                exported=[];total=0
                for index,row in enumerate(files):
                    if self.stop.is_set():raise ValueError('stop observed during workspace export')
                    if len(exported)>=8:break
                    if not isinstance(row,dict):raise ValueError('workspace file metadata required')
                    relative=row.get('relative_path');length=row.get('length')
                    arguments('dynamic.file',{'relative_path':relative},self.remote.profile)
                    if type(length) is not int or not 0<=length<=4*1024**2 or total+length>16*1024**2:continue
                    if relative.casefold()==(self.prepared+'.exe').casefold():continue
                    metadata=self.runtime.call('guest.file.capture',{'relative_path':relative},identity(opid,'file:'+str(index)))
                    raw=self.runtime.download(opaque(metadata['file_id']),maximum=4*1024**2)
                    digest=hashlib.sha256(raw).hexdigest()
                    if metadata.get('kind')!='file' or metadata.get('length')!=len(raw) or metadata.get('sha256')!=digest:
                        raise ValueError('captured workspace file identity mismatch')
                    # Do not automatically duplicate the submitted executable,
                    # including byte-identical renamed copies, into reports.
                    if digest==self.description['sample']['sha256']:continue
                    if total+len(raw)>16*1024**2:continue
                    artifact=self.publish('file',raw);captured.append(artifact);total+=len(raw)
                    exported.append({'relative_path':relative,'evidence':artifact,'untrusted':True})
                result={**result,'exported_files':exported,'automatic_export_limit':8,
                        'automatic_export_max_file_bytes':4*1024**2,'automatic_export_max_total_bytes':16*1024**2,
                        'export_is_complete':False}

            elif method=='dynamic.file':result=self.runtime.call('guest.file.capture',params,opid)
            else:
                if self.process_id is None:raise ValueError('known launched process required')
                if method=='dynamic.stop':
                    processes=self.runtime.call('guest.processes',{})
                    exited=any(row.get('process_id')==self.process_id and row.get('exited') is True for row in processes.get('processes',[]))
                    result={'already_exited':True,'descendant_cleanup_confirmed':False} if exited else self.runtime.call('guest.process.stop',{'process_id':self.process_id},opid)
                else:
                    mapping={'dynamic.observe':'guest.ui','dynamic.logs':'guest.logs','dynamic.tap':'guest.input.click',
                             'dynamic.text':'guest.input.text','dynamic.key':'guest.input.key'}
                    result=self.runtime.call(mapping[method],{'process_id':self.process_id,**params},opid)
        if method=='dynamic.launch':
            self.launched=True;self.next_live=0
        if method=='dynamic.stop':self.launched=False
        if method=='dynamic.observe' and self.launched:
            # A bounded baseline observation window, with committed snapshots
            # visible while this operation is still in progress.
            for _ in range(3):
                self.phase='baseline-live-capture'
                self.capture_live()
                self.phase='baseline-observe-wait'
                if self.stop.wait(5):raise ValueError('stop observed during baseline observation')
        artifacts=list(captured)
        if isinstance(result.get('evidence'),dict):artifacts.append(self.artifact(result['evidence']))
        if 'file_id' in result:artifacts.append(self.artifact(result))
        observation={key:value for key,value in result.items() if key not in ('elements','evidence','file_id','base64')}
        if 'elements' in result:observation['ui_element_count']=len(result['elements'])
        raw=json.dumps(result,sort_keys=True,allow_nan=False).encode()
        # Preserve complete bounded UI/manifest text privately, not oversized
        # event bodies. A file reference is never accepted as a host path.
        if len(raw)>32768 or ('elements' in result and not artifacts):
            artifacts.append(self.publish('manifest',raw))
            observation={'observation_in_private_blob':True,'untrusted':True}
        return observation,artifacts

    def close(self):
        if self.runtime is not None:self.runtime.close()


def run(args):
    remote=DynamicRemote(args.config)
    if not 60<=args.seconds<=18000:raise ValueError('bounded hosted worker deadline required')
    if remote.profile=='windows-host':
        if os.name!='nt' or ctypes.windll.shell32.IsUserAnAdmin():raise ValueError('effective ordinary-user Windows token required before ingress')
        import win32api
        import win32con
        import win32security
        token=win32security.OpenProcessToken(win32api.GetCurrentProcess(),win32con.TOKEN_QUERY)
        try:
            integrity,_=win32security.GetTokenInformation(token,win32security.TokenIntegrityLevel)
            if (win32security.ConvertSidToStringSid(integrity)!='S-1-16-8192'
                    or win32security.GetTokenInformation(token,win32security.TokenElevation)):
                raise ValueError('effective non-elevated medium-integrity token required before ingress')
        finally:token.Close()
    elif os.name=='nt' or os.getuid()==0:raise ValueError('unprivileged Linux namespace supervisor required')
    stop=threading.Event()
    for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda *_:stop.set())
    runtime=None
    with tempfile.TemporaryDirectory(prefix='artex-dynamic-') as temporary:
        root=Path(temporary).resolve()
        profile='android-preflight' if remote.profile in ('android-offline','android-network') else 'windows-preflight'
        if requirements(profile,probe(root)):raise ValueError('actual hosted allocation requirements not met before sample ingress')
        description=remote.request('describe')
        if description.get('stop'):return 0
        if (description.get('session_id')!=remote.sid or description.get('profile')!=remote.profile
                or description.get('source_sha')!=remote.source_sha):raise ValueError('worker/source/session correlation rejected')
        runtime=Runtime(remote,root,description,args.sdk,args.java_home,stop)
        def heartbeat():
            while not stop.wait(15):
                try:
                    if remote.request('heartbeat').get('stop'):stop.set()
                except Exception:
                    # Losing session authority must stop new actions. Do not
                    # keep executing offline while the controller is unknown.
                    stop.set()
        thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
        deadline=time.monotonic()+args.seconds
        try:
            while not stop.is_set() and time.monotonic()<deadline:
                claim=remote.request('claim')  # Never resend an uncertain claim.
                if claim.get('stop'):break
                operation=claim.get('operation')
                if not operation:
                    if claim.get('blocked'):break
                    if runtime.launched and time.monotonic()>=runtime.next_live:runtime.capture_live()
                    stop.wait(2);continue
                opid=opaque(operation['operation_id']);state='ambiguous'
                try:
                    observation,evidence=runtime.execute(operation)
                    result={'observation':observation,'evidence':evidence,'untrusted':True,
                            'containment_verified':False,'host_mode':remote.profile=='windows-host'}
                    if len(json.dumps(result).encode())>60000:raise ValueError('operation result capacity')
                    state='succeeded'
                except Exception as exc:
                    result={'error_category':'runtime_action_or_evidence_unavailable','automatic_replay':False,
                            'containment_verified':False,'failure_stage':runtime.phase}
                    print('::error title=Dynamic worker action::'+json.dumps({'method':operation['method'],'failure_stage':runtime.phase,'category':type(exc).__name__,'automatic_replay':False},sort_keys=True),flush=True)
                # Never resend completion after a lost acknowledgement. The
                # persistent controller operation remains the source of truth.
                remote.request('complete',{'operation_id':opid,'state':state,'result':result})
                if state!='succeeded':return 1
                if operation['method']=='dynamic.stop':return 0
            return 0 if stop.is_set() else 1
        finally:
            stop.set()
            try:runtime.close()
            finally:thread.join(timeout=45)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--config',required=True)
    parser.add_argument('--seconds',type=int,default=18000);parser.add_argument('--sdk');parser.add_argument('--java-home')
    args=parser.parse_args();return run(args)


if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception:raise SystemExit('Private dynamic worker stopped; no action replay or execution fallback; private details withheld') from None
