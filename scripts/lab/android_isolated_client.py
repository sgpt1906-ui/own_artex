#!/usr/bin/env python3
"""Trusted host pipe client for the policy-gated offline APK runtime. BUILD ONLY.

No automatic restart/action retry, no arbitrary shell, no public listener and no
implicit admission. A failed side-effect call is an ambiguous outcome.
"""
import base64
import hashlib
import json
import os
import selectors
import signal
import subprocess
import tempfile
import threading
import time
import uuid

from android_isolated_runtime import bubblewrap,METHODS,MAX_FRAME
from guest_protocol import decode
from quarantine import opaque

READ_ONLY=frozenset(('android.status','android.observe','android.screen','android.logs','android.evidence'))

class AndroidOutcomeAmbiguous(Exception):pass
class AndroidObservationUnavailable(ValueError):pass

class IsolatedAndroid:
    def __init__(self,sdk,work,code,policy,payload,java_home,startup_diagnostic=None,stop_event=None,network=False):
        self.stop_event=stop_event
        if stop_event is not None and stop_event.is_set():raise ValueError('Android startup cancelled before engine launch')
        self.log=tempfile.TemporaryFile()
        self.process=subprocess.Popen(bubblewrap(sdk,work,code,policy,payload,java_home,network=network),
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.log,start_new_session=True,bufsize=0,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
        self.buffer=bytearray();self.lock=threading.Lock();self.ready=False
        try:
            os.set_blocking(self.process.stdin.fileno(),False)
            result=decode(self._read(750),MAX_FRAME)
            if result.get('ready') is not True or result.get('profile')!=('android-network-unverified' if network else 'android-offline-unverified'):
                raise ValueError('isolated Android startup rejected')
            self.ready=True
        except Exception:
            if startup_diagnostic is not None:
                # Only a trusted-host fixture supplies this callback. Never
                # release raw engine stderr, paths, identities or environment.
                self.log.seek(0);text=self.log.read(65536).decode(errors='ignore').lower()
                markers={
                    'namespace_permission':('no permissions to create','operation not permitted','permission denied'),
                    'namespace_error':('bwrap:',),
                    'missing_runtime_file':('no such file or directory','not found'),
                    'library_error':('error while loading shared libraries',),
                    'runtime_command':('android command unavailable',),
                    'runtime_timeout':('android command deadline','isolated emulator boot unavailable'),
                    'runtime_emulator_exit':('isolated emulator exited',),
                    'runtime_policy':('explicit reviewed offline android policy','fixed submitted apk integrity'),
                    'runtime_offline':('offline namespace must contain',),
                    'python_import':('modulenotfounderror','importerror'),
                }
                summary={key:any(marker in text for marker in values) for key,values in markers.items()}
                for line in text.splitlines():
                    try:record=json.loads(line)
                    except ValueError:continue
                    if not isinstance(record,dict):continue
                    if record.get('artex_runtime_failure') in ('boot_deadline','command_unavailable','command_capacity','emulator_exited','other_rejected'):
                        summary['engine_failure']=record['artex_runtime_failure']
                    boot=record.get('artex_boot_diagnostic')
                    keys={'mentions_boot_completed','mentions_adb_failure','mentions_kvm_error','mentions_graphics_error','mentions_fatal','emulator_running'}
                    if isinstance(boot,dict) and set(boot)==keys and all(type(value) is bool for value in boot.values()):summary['boot_diagnostic']=boot
                try:startup_diagnostic(summary)
                except Exception:pass
            self.close();raise ValueError('isolated Android unavailable; no fallback started') from None

    def _write(self,frame,timeout=15):
        # A stalled guest must not block the trusted host indefinitely, and an
        # unbuffered pipe write is not guaranteed to consume the whole frame.
        deadline=time.monotonic()+timeout;offset=0
        with selectors.DefaultSelector() as selector:
            descriptor=self.process.stdin.fileno();selector.register(descriptor,selectors.EVENT_WRITE)
            while offset<len(frame):
                if self.stop_event is not None and self.stop_event.is_set():raise ValueError('Android transport cancelled; no replay')
                remaining=deadline-time.monotonic()
                if remaining<=0:raise ValueError('isolated Android write deadline')
                if not selector.select(min(remaining,1)):continue
                try:written=os.write(descriptor,frame[offset:offset+65536])
                except BlockingIOError:continue
                if written<=0:raise ValueError('isolated Android pipe unavailable')
                offset+=written

    def _read(self,timeout):
        deadline=time.monotonic()+timeout
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout,selectors.EVENT_READ)
            while True:
                if self.stop_event is not None and self.stop_event.is_set():raise ValueError('Android startup/observation cancelled; no replay')
                newline=self.buffer.find(b'\n')
                if newline>=0:
                    frame=bytes(self.buffer[:newline]);del self.buffer[:newline+1]
                    if len(frame)>MAX_FRAME:raise ValueError('isolated Android frame capacity')
                    return frame
                if len(self.buffer)>MAX_FRAME or os.fstat(self.log.fileno()).st_size>16*1024**2:
                    raise ValueError('isolated Android output capacity')
                remaining=deadline-time.monotonic()
                if remaining<=0:raise ValueError('isolated Android observation deadline')
                events=selector.select(min(remaining,1))
                if not events:
                    if self.process.poll() is not None:raise ValueError('isolated Android worker exited')
                    continue
                raw=os.read(self.process.stdout.fileno(),65536)
                if not raw:raise ValueError('isolated Android worker stream ended')
                self.buffer.extend(raw)

    def call(self,method,params,operation_id=None):
        if method not in METHODS or not isinstance(params,dict) or not self.ready:raise ValueError('fixed Android operation unavailable')
        identity=opaque(operation_id) if operation_id is not None else str(uuid.uuid4())
        frame=json.dumps({'id':identity,'method':method,'params':params},allow_nan=False).encode()+b'\n'
        if len(frame)>MAX_FRAME:raise ValueError('Android operation frame capacity')
        sent=False
        with self.lock:
            try:
                sent=True;self._write(frame)
                response=decode(self._read(180),MAX_FRAME)
                if isinstance(response,dict) and response.get('id')==identity and response.get('ok') is False and isinstance(response.get('error'),str) and method in READ_ONLY:
                    # A complete correlated read rejection leaves the pipe in
                    # sync. The caller may retry an observation, never a side
                    # effect; malformed/unmatched frames still close it below.
                    raise AndroidObservationUnavailable('isolated observation not available yet; side effects must not be retried')
                if not isinstance(response,dict) or response.get('id')!=identity or response.get('ok') is not True or not isinstance(response.get('result'),dict):
                    raise ValueError('Android operation unavailable or conflicting')
                return response['result']
            except AndroidObservationUnavailable:raise
            except Exception:
                # Stop the engine after a broken exchange: unread frames must
                # never be mistaken for the next command's acknowledgement.
                self.ready=False
                try:self.close()
                except Exception:pass
                if sent and method not in READ_ONLY:raise AndroidOutcomeAmbiguous('Android side effect uncertain; no automatic replay') from None
                raise ValueError('isolated Android evidence unavailable') from None

    def download(self,file_id,maximum=32*1024**2):
        opaque(file_id);result=bytearray();expected=None;digest=None;offset=0
        while expected is None or offset<expected:
            value=self.call('android.evidence',{'file_id':file_id,'offset':offset})
            length=value.get('length');sha=value.get('sha256')
            if type(length) is not int or not 0<=length<=maximum or not isinstance(sha,str) or len(sha)!=64:
                raise ValueError('isolated evidence metadata capacity')
            if expected is None:expected=length;digest=sha
            if length!=expected or sha!=digest or value.get('offset')!=offset:raise ValueError('isolated evidence cursor changed')
            raw=base64.b64decode(value['base64'],validate=True)
            if len(raw)>65536 or offset+len(raw)>expected or (not raw and offset<expected):raise ValueError('isolated evidence cursor capacity')
            result.extend(raw);offset+=len(raw)
        if hashlib.sha256(result).hexdigest()!=digest:raise ValueError('isolated evidence digest mismatch')
        return bytes(result)

    def close(self):
        self.ready=False
        if self.process.poll() is None:
            try:os.killpg(self.process.pid,signal.SIGTERM);self.process.wait(timeout=25)
            except (ProcessLookupError,subprocess.TimeoutExpired):
                try:os.killpg(self.process.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                self.process.wait(timeout=10)
        for stream in (self.process.stdin,self.process.stdout):
            if stream is not None:
                try:stream.close()
                except OSError:pass
        self.log.close()

    def __enter__(self):return self
    def __exit__(self,*_):self.close()
