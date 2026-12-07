#!/usr/bin/env python3
"""Policy-gated submitted-APK runtime in an offline filesystem/network namespace.

BUILD ONLY / UNVERIFIED. Submitted execution requires explicit controller policy.
A reviewed GitHub-hosted job must provision SDK/KVM/bubblewrap and pass boundary
checks before promotion. There is no host/native or unisolated emulator fallback.
The parent exposes fixed JSON actions through pipes, never a shell command tool.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import sqlite3
import signal
import subprocess
import sys
import time
import threading
import uuid
import xml.etree.ElementTree as ET

MAX_FRAME=1024*1024
PACKAGE=re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*){1,15}')
METHODS=frozenset(('android.prepare','android.launch','android.observe','android.screen','android.logs',
                   'android.tap','android.text','android.key','android.force_stop','android.status','android.evidence'))


def package_name(value):
    if not isinstance(value,str) or not PACKAGE.fullmatch(value) or len(value)>255:
        raise ValueError('canonical Android package required')
    if value=='android' or value.startswith(('com.android.','com.google.android.')):
        raise ValueError('system package replacement is not an analysis capability')
    return value


def bounded(args,timeout=60,maximum=8*1024**2,input=None):
    import tempfile
    with tempfile.TemporaryFile() as output:
        process=subprocess.Popen(args,stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                                 stdout=output,stderr=subprocess.DEVNULL,start_new_session=True)
        try:
            if input is not None:process.stdin.write(input);process.stdin.close()
            deadline=time.monotonic()+timeout
            while process.poll() is None:
                if time.monotonic()>deadline or os.fstat(output.fileno()).st_size>maximum:raise ValueError('Android command deadline/output capacity')
                time.sleep(.05)
            if process.returncode or os.fstat(output.fileno()).st_size>maximum:raise ValueError('Android command unavailable')
            output.seek(0);return output.read(maximum+1)
        finally:
            if process.poll() is None:
                try:os.killpg(process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                process.wait(timeout=10)


def bubblewrap(sdk,work,code,policy,payload,java_home,network=False):
    if os.getuid()==0:raise ValueError('unprivileged namespace launcher required')
    paths=[Path(value) for value in (sdk,work,code,policy,payload,java_home)]
    for path in paths:
        if not path.is_absolute() or any(item.is_symlink() for item in (path,*path.parents)):
            raise ValueError('explicit non-symlink runtime paths required')
    sdk,work,code,policy,payload,java_home=paths
    if not (java_home/'bin/java').is_file() or not os.access(java_home/'bin/java',os.X_OK):raise ValueError('explicit reviewed Java runtime required')
    if work.stat().st_uid!=os.getuid() or work.stat().st_mode&0o077:raise ValueError('private owned Android work directory required')
    if any(work.iterdir()):raise ValueError('fresh empty Android allocation work directory required')
    if not shutil.which('bwrap') or not Path('/dev/kvm').is_char_device():raise ValueError('reviewed bubblewrap and KVM required')
    from preflight import probe,requirements
    resources=probe(work)
    if requirements('android-preflight',resources):raise ValueError('actual allocation does not meet Android requirements; no sample ingress')
    args=['bwrap','--unshare-all','--die-with-parent','--new-session','--clearenv','--cap-drop','ALL',
          '--ro-bind','/usr','/usr','--proc','/proc','--dev','/dev','--dev-bind','/dev/kvm','/dev/kvm',
          '--tmpfs','/tmp','--dir','/etc','--dir','/run','--dir','/input','--dir','/opt',
          '--bind',str(work),'/work','--ro-bind',str(sdk),'/opt/android-sdk',
          '--ro-bind',str(code),'/opt/artex-lab','--ro-bind',str(java_home),'/opt/java','--ro-bind',str(policy),'/input/policy.json',
          '--ro-bind',str(payload),'/input/payload.apk',
          '--setenv','HOME','/work/home','--setenv','ANDROID_SDK_ROOT','/opt/android-sdk',
          '--setenv','ANDROID_HOME','/opt/android-sdk','--setenv','ANDROID_AVD_HOME','/work/avd',
          '--setenv','JAVA_HOME','/opt/java',
          '--setenv','PATH','/opt/java/bin:/opt/android-sdk/platform-tools:/opt/android-sdk/emulator:/usr/bin:/bin',
          '--setenv','LANG','C.UTF-8','--setenv','TMPDIR','/tmp','--chdir','/work']
    if network:
        args[2:2]=['--share-net']
        for source in ('/etc/resolv.conf','/etc/hosts'):
            if Path(source).is_file():args.extend(['--ro-bind',source,source])
    for library in ('/lib','/lib64','/bin','/sbin'):
        if Path(library).exists():args.extend(['--ro-bind',library,library])
    args.extend(['python3','-I','-B','/opt/artex-lab/android_isolated_runtime.py','engine'])
    return args


class OfflineAndroid:
    def __init__(self,policy):
        if not isinstance(policy,dict) or set(policy) not in ({'version','enabled','package','api_level','image','payload_sha256','source_sha','boundary_review'}, {'version','enabled','package','api_level','image','payload_sha256','source_sha','boundary_review','network_mode'}):
            raise ValueError('explicit reviewed offline Android policy required')
        if policy['version']!=1 or policy['enabled'] is not True:raise ValueError('offline Android profile disabled')
        self.package=None if policy['package']=='auto' else package_name(policy['package'])
        for key in ('payload_sha256','source_sha','boundary_review'):
            if not isinstance(policy[key],str) or not re.fullmatch('[0-9a-f]{64}' if key!='source_sha' else '[0-9a-f]{40}',policy[key]):
                raise ValueError('reviewed source/boundary/payload identities required')
        if type(policy['api_level']) is not int or not 29<=policy['api_level']<=36:raise ValueError('reviewed emulator API required')
        expected='system-images;android-'+str(policy['api_level'])+';default;x86_64'
        if policy['image']!=expected:raise ValueError('fixed no-Google emulator image required')
        self.network=policy.get('network_mode','offline')=='host'
        if policy.get('network_mode','offline') not in ('offline','host'):raise ValueError('explicit Android network mode required')
        self.policy=policy;self.emulator=None;self.log=None;self.prepared=False
        self.stop_event=threading.Event();self.monitor_thread=None
        self.root=Path('/work');self.files=self.root/'evidence';self.files.mkdir(mode=0o700,exist_ok=True)
        self.evidence_cache={};self.evidence_bytes=0

    def adb(self,*args,timeout=60):
        return bounded(['adb','-s','emulator-5554',*args],timeout=timeout)

    def start(self):
        # These are runtime containment requirements, not an executed claim.
        # A namespace with any non-loopback network interface is rejected.
        interfaces={name for _,name in socket.if_nameindex()}
        if not self.network and interfaces!={'lo'}:raise ValueError('offline namespace must contain only loopback networking')
        for forbidden in ('/run/secrets','/var/run/docker.sock','/app/keys','/root/.config/rclone'):
            if Path(forbidden).exists():raise ValueError('forbidden host authority visible in Android namespace')
        payload=Path('/input/payload.apk');digest=hashlib.sha256()
        with payload.open('rb') as source:
            for raw in iter(lambda:source.read(1024**2),b''):digest.update(raw)
        if payload.stat().st_size>512*1024**2 or digest.hexdigest()!=self.policy['payload_sha256']:
            raise ValueError('fixed submitted APK integrity mismatch')
        for directory in ('home','avd'):(self.root/directory).mkdir(mode=0o700,exist_ok=True)
        managers=sorted(Path('/opt/android-sdk/cmdline-tools').glob('*/bin/avdmanager'))
        if len(managers)!=1:raise ValueError('one reviewed offline SDK command-line toolset required')
        bounded([str(managers[0]),'create','avd','--force','--name','artex-offline','--package',self.policy['image'],
                 '--device','pixel_6'],timeout=120,input=b'no\n')
        # Use ADB's default LOCAL server specification in this offline network
        # namespace. An explicit tcp:<host>:<port> can select remote-server
        # mode, which refuses to start the missing local daemon. --clearenv
        # prevents inheriting a host-side server address.
        # Start the namespace-local ADB server explicitly, before the emulator.
        bounded(['adb','start-server'],timeout=30)
        self.log=(self.root/'emulator.private.log').open('xb')
        self.emulator=subprocess.Popen(['emulator','-avd','artex-offline','-port','5554','-accel','on',
            '-no-window','-gpu','swiftshader_indirect','-no-snapshot-load','-no-snapshot-save','-noaudio',
            '-no-boot-anim','-camera-back','none','-camera-front','none','-memory','4096','-cores','2'],
            stdin=subprocess.DEVNULL,stdout=self.log,stderr=self.log,start_new_session=True)
        def monitor():
            while not self.stop_event.wait(1):
                try:
                    exhausted=shutil.disk_usage(self.root).free<2*1024**3 or os.fstat(self.log.fileno()).st_size>64*1024**2
                    exited=self.emulator.poll() is not None
                except OSError:exhausted=True;exited=False
                if exhausted or exited:
                    # Interrupt even an idle stdin read. The main-thread signal
                    # handler runs the normal emulator/process cleanup finally.
                    self.stop_event.set();os.kill(os.getpid(),signal.SIGTERM);return
        self.monitor_thread=threading.Thread(target=monitor,daemon=True);self.monitor_thread.start()
        deadline=time.monotonic()+600
        while time.monotonic()<deadline:
            if self.emulator.poll() is not None:raise ValueError('isolated emulator exited during boot')
            try:
                if self.adb('shell','getprop','sys.boot_completed',timeout=10).strip()==b'1':return
            except ValueError:pass
            time.sleep(2)
        self.log.flush()
        with (self.root/'emulator.private.log').open('rb') as diagnostic:
            head=diagnostic.read(32768);diagnostic.seek(max(0,os.fstat(diagnostic.fileno()).st_size-32768));tail=diagnostic.read(32768)
        text=(head+tail).decode(errors='ignore').lower()
        print(json.dumps({'artex_boot_diagnostic':{
            'mentions_boot_completed':'boot completed' in text,
            'mentions_adb_failure':any(marker in text for marker in ('unable to connect to adb','adb connection failed','adb server is not running')),
            'mentions_kvm_error':'kvm' in text and any(marker in text for marker in ('permission denied','failed','not available')),
            'mentions_graphics_error':any(marker in text for marker in ('failed to initialize vulkan','could not initialize opengl','failed to initialize egl')),
            'mentions_fatal':any(marker in text for marker in ('fatal','panic:')),
            'emulator_running':self.emulator.poll() is None,
        }}),file=sys.stderr,flush=True)
        raise ValueError('isolated emulator boot unavailable')

    def artifact(self,kind,raw):
        if len(raw)>32*1024**2:raise ValueError('private Android evidence capacity')
        digest=hashlib.sha256(raw).hexdigest();key=(kind,digest)
        if key in self.evidence_cache:return dict(self.evidence_cache[key])
        if len(self.evidence_cache)>=4096 or self.evidence_bytes+len(raw)>512*1024**2:
            raise ValueError('private Android cumulative evidence capacity')
        if shutil.disk_usage(self.root).free<len(raw)+64*1024**2:raise ValueError('private Android evidence disk reserve')
        identity=str(uuid.uuid4());path=self.files/identity;path.write_bytes(raw);path.chmod(0o600)
        metadata={'file_id':identity,'kind':kind,'length':len(raw),'sha256':digest,'untrusted':True}
        self.evidence_cache[key]=metadata;self.evidence_bytes+=len(raw)
        return dict(metadata)

    def execute(self,method,params):
        if method not in METHODS or not isinstance(params,dict):raise ValueError('unsupported fixed Android method')
        expected={'android.tap':{'x','y'},'android.text':{'text'},'android.key':{'key'},'android.evidence':{'file_id','offset'}}.get(method,set())
        if set(params)!=expected:raise ValueError('invalid fixed Android arguments')
        if method=='android.evidence':
            identity=str(uuid.UUID(params['file_id']))
            if identity!=params['file_id'] or identity[14]!='4':raise ValueError('private evidence identity required')
            path=self.files/identity;offset=params['offset']
            if path.is_symlink() or not path.is_file() or type(offset) is not int or not 0<=offset<=path.stat().st_size:raise ValueError('private evidence cursor')
            length=path.stat().st_size
            if length>32*1024**2:raise ValueError('private evidence file capacity')
            digest=hashlib.sha256()
            with path.open('rb') as source:
                for raw in iter(lambda:source.read(1024**2),b''):digest.update(raw)
                source.seek(offset);chunk=source.read(65536)
            return {'file_id':identity,'offset':offset,'length':length,'sha256':digest.hexdigest(),'base64':base64.b64encode(chunk).decode(),'untrusted':True}
        if method=='android.status':return {'ready':self.prepared,'network_mode':'host' if self.network else 'offline-namespace','containment_verified':False}
        if method=='android.prepare':
            if self.package is None:
                # Decode package identity only INSIDE the offline namespace.
                # The untrusted APK is not parsed by a credential-bearing host.
                tools=sorted(Path('/opt/android-sdk/build-tools').glob('*/aapt'))
                if not tools:raise ValueError('reviewed offline APK identity decoder unavailable')
                raw=bounded([str(tools[-1]),'dump','badging','/input/payload.apk'],timeout=30,maximum=1024*1024)
                match=re.search(rb"^package: name='([A-Za-z][A-Za-z0-9_.]{1,254})'",raw,re.MULTILINE)
                if not match:raise ValueError('canonical APK package identity unavailable')
                self.package=package_name(match.group(1).decode('ascii'))
            self.adb('install','--no-streaming','-r','/input/payload.apk',timeout=120)
            data=self.adb('shell','pm','path',self.package)
            if not data.strip().startswith(b'package:'):raise ValueError('declared APK package was not installed')
            self.prepared=True
            return {'installed':True,'package':self.package,'executed':False}
        if not self.prepared:raise ValueError('explicit APK preparation required')
        if method=='android.launch':
            self.adb('shell','monkey','-p',self.package,'-c','android.intent.category.LAUNCHER','1',timeout=60)
            return {'launch_requested':True,'outcome_requires_observation':True}
        if method=='android.force_stop':
            self.adb('shell','am','force-stop',self.package)
            return {'force_stop_requested':True,'guest_reset_confirmed':False}
        if method=='android.observe':
            self.adb('shell','uiautomator','dump','/sdcard/artex-offline-tree.xml',timeout=30)
            raw=self.adb('exec-out','cat','/sdcard/artex-offline-tree.xml')
            if len(raw)>4*1024**2:raise ValueError('Android UI tree capacity')
            tree=ET.fromstring(raw);rows=[]
            for node in tree.iter('node'):
                if len(rows)>=128:break
                rows.append({key:node.get(key,'')[:128] for key in ('text','resource-id','class','package','content-desc','bounds','clickable','enabled')})
            return {'elements':rows,'truncated':len(rows)>=128,'evidence':self.artifact('ui-tree',raw),'untrusted':True}
        if method=='android.screen':
            raw=self.adb('exec-out','screencap','-p')
            if not raw.startswith(b'\x89PNG\r\n\x1a\n'):raise ValueError('Android screen format')
            return self.artifact('screenshot',raw)
        if method=='android.logs':
            pid=self.adb('shell','pidof',self.package).decode().strip().split()
            if len(pid)==1 and re.fullmatch('[0-9]{1,7}',pid[0]):
                return self.artifact('log',self.adb('logcat','-d','-t','500','--pid='+pid[0]))
            # An exited/crashed app must not erase its diagnostic record. This
            # is the dedicated offline emulator's bounded system log, explicitly
            # labeled rather than misrepresented as PID-filtered app output.
            raw=b'No unique live app PID; dedicated offline emulator log follows.\n'
            return self.artifact('log',raw+self.adb('logcat','-d','-t','500'))
        if method=='android.tap':
            if any(type(params[key]) is not int or not 0<=params[key]<=10000 for key in ('x','y')):raise ValueError('Android input coordinates')
            self.adb('shell','input','tap',str(params['x']),str(params['y']))
        elif method=='android.key':
            keys={'ENTER':66,'TAB':61,'BACK':4,'HOME':3,'UP':19,'DOWN':20,'LEFT':21,'RIGHT':22,'BACKSPACE':67}
            if params['key'] not in keys:raise ValueError('fixed Android navigation key required')
            self.adb('shell','input','keyevent',str(keys[params['key']]))
        elif method=='android.text':
            text=params['text']
            if not isinstance(text,str) or len(text.encode())>4096 or '\x00' in text:raise ValueError('bounded literal Android text required')
            # Only generated base64 enters the guest shell syntax. Decoded text
            # remains a quoted command argument; it is never eval'd as code.
            encoded=base64.b64encode(text.replace(' ','%s').encode()).decode()
            self.adb('shell','input text "$(printf %s '+encoded+' | base64 -d)"')
        return {'input_sent':True,'outcome_requires_observation':True}

    def stop(self):
        self.stop_event.set()
        if self.monitor_thread is not None and self.monitor_thread is not threading.current_thread():self.monitor_thread.join(timeout=2)
        if self.emulator is not None and self.emulator.poll() is None:
            try:os.killpg(self.emulator.pid,signal.SIGTERM);self.emulator.wait(timeout=20)
            except (ProcessLookupError,subprocess.TimeoutExpired):
                try:os.killpg(self.emulator.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                self.emulator.wait(timeout=10)
        if self.log is not None:self.log.close()


def frame_object(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError('duplicate Android protocol key')
        value[key]=item
    return value


def engine():
    policy=json.loads(Path('/input/policy.json').read_text());runtime=OfflineAndroid(policy)
    ledger=sqlite3.connect('/work/operations.sqlite3');ledger.execute('PRAGMA synchronous=FULL')
    ledger.execute('CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,digest TEXT NOT NULL,state TEXT NOT NULL,response TEXT)');ledger.commit()
    def stop_signal(*_):raise SystemExit('Offline Android allocation stopping; cleanup not attested')
    for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,stop_signal)
    try:
        runtime.start();print(json.dumps({'ready':True,'profile':'android-network-unverified' if runtime.network else 'android-offline-unverified','sample_execution_enabled_by_controller':False}),flush=True)
        while True:
            raw=sys.stdin.buffer.readline(MAX_FRAME+1)
            if not raw:break
            identity=None
            try:
                if len(raw)>MAX_FRAME or not raw.endswith(b'\n'):raise ValueError('Android frame capacity')
                value=json.loads(raw,object_pairs_hook=frame_object,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite Android frame')))
                if not isinstance(value,dict) or set(value)!={'id','method','params'}:raise ValueError('Android frame shape')
                identity=str(uuid.UUID(value['id']))
                if identity!=value['id'] or identity[14]!='4':raise ValueError('canonical UUID4 operation identity required')
                digest=hashlib.sha256(json.dumps({'method':value['method'],'params':value['params']},sort_keys=True,allow_nan=False).encode()).hexdigest()
                previous=ledger.execute('SELECT digest,state,response FROM operations WHERE id=?',(identity,)).fetchone()
                if previous:
                    if previous[0]!=digest or previous[1]!='completed':raise ValueError('operation conflict or ambiguous prior outcome')
                    response=json.loads(previous[2])
                else:
                    with ledger:ledger.execute('INSERT INTO operations VALUES (?,?,?,NULL)',(identity,digest,'running'))
                    result=runtime.execute(value['method'],value['params'])
                    response={'id':identity,'ok':True,'result':result}
                    with ledger:ledger.execute('UPDATE operations SET state=?,response=? WHERE id=?',('completed',json.dumps(response),identity))
            except Exception:response={'id':identity,'ok':False,'error':'Android action unavailable; side-effect outcome may be ambiguous'}
            serialized=json.dumps(response)
            if len(serialized.encode())>MAX_FRAME:raise ValueError('Android response frame capacity')
            print(serialized,flush=True)
    finally:runtime.stop();ledger.close()


def main():
    parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('engine');launch=sub.add_parser('launch')
    for name in ('sdk','work','code','policy','payload','java-home'):launch.add_argument('--'+name,required=True)
    args=parser.parse_args();os.umask(0o077)
    if args.command=='engine':engine()
    else:
        # No fallback is attempted if namespaces/KVM are unavailable.
        os.execvp('bwrap',bubblewrap(args.sdk,args.work,args.code,args.policy,args.payload,args.java_home))

if __name__=='__main__':
    try:main()
    except Exception as exc:
        known={'isolated emulator boot unavailable':'boot_deadline','Android command unavailable':'command_unavailable',
               'Android command deadline/output capacity':'command_capacity','isolated emulator exited during boot':'emulator_exited'}
        print(json.dumps({'artex_runtime_failure':known.get(str(exc),'other_rejected')}),file=sys.stderr,flush=True)
        raise SystemExit('Offline Android runtime rejected; unisolated fallback was not attempted') from None
