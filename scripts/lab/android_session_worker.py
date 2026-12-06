#!/usr/bin/env python3
"""Private pull worker for repository-owned harmless Android fixture ONLY.

No APK/path/shell/URL is accepted from controller operations. Host provisioning
must supply an isolated emulator, no account credentials and a private route.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import threading
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from android_fixture_test import build, PACKAGE
from client import NoRedirect
from quarantine import opaque

MAX_OUTPUT=8*1024**2


class AndroidFixture:
    def __init__(self,serial):
        if not isinstance(serial,str) or not serial.startswith('emulator-') or not serial[9:].isdigit():
            raise ValueError('local emulator serial required')
        self.serial=serial; self.apk=None
    def adb(self,*args,timeout=60):
        # Output is spooled to a private file, not an unbounded memory pipe.
        import tempfile
        with tempfile.TemporaryFile() as output:
            process=subprocess.Popen(['adb','-s',self.serial,*args],stdout=output,stderr=subprocess.DEVNULL)
            try:
                deadline=time.monotonic()+timeout
                while process.poll() is None:
                    if time.monotonic()>deadline or os.fstat(output.fileno()).st_size>MAX_OUTPUT:
                        process.kill(); process.wait(); raise ValueError('fixture command capacity/deadline')
                    time.sleep(0.05)
                if process.returncode: raise ValueError('fixture command failed')
                if os.fstat(output.fileno()).st_size>MAX_OUTPUT: raise ValueError('fixture output capacity')
                output.seek(0); return output.read(MAX_OUTPUT+1)
            finally:
                if process.poll() is None: process.kill(); process.wait()
    def tree(self):
        self.adb('shell','uiautomator','dump','/sdcard/artex-fixture-live.xml',timeout=30)
        return self.adb('exec-out','cat','/sdcard/artex-fixture-live.xml')
    def execute(self,method,params):
        if params!={}: raise ValueError('fixture operations accept no arguments')
        if method=='fixture.prepare':
            if self.adb('shell','getprop','sys.boot_completed').strip()!=b'1': raise ValueError('emulator not ready')
            self.apk=build()
            self.adb('install','-r',str(self.apk),timeout=120)
            self.adb('shell','am','force-stop',PACKAGE)
            return {'installed':True,'fixture_only':True},[]
        if method=='fixture.launch':
            self.adb('shell','am','start','-W','-n',PACKAGE+'/.MainActivity')
            return {'launched':True},[]
        if method=='fixture.observe':
            raw=self.tree(); tree=ET.fromstring(raw)
            values=[node.get('text','') for node in tree.iter('node') if node.get('text','').startswith('Counter: ')]
            return {'counter_labels':values,'untrusted':True},[('ui-tree',raw)]
        if method=='fixture.advance':
            import re
            tree=ET.fromstring(self.tree())
            matches=[node for node in tree.iter('node') if node.get('text','').casefold()=='advance fixture']
            if len(matches)!=1: raise ValueError('fixture control unavailable')
            bounds=re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]',matches[0].get('bounds',''))
            if not bounds: raise ValueError('invalid fixture bounds')
            x1,y1,x2,y2=map(int,bounds.groups())
            if not 0<=x1<=x2<=10000 or not 0<=y1<=y2<=10000: raise ValueError('invalid fixture coordinates')
            counters=[node.get('text','') for node in tree.iter('node') if re.fullmatch(r'Counter: [0-9]{1,6}',node.get('text',''))]
            if len(counters)!=1: raise ValueError('fixture counter unavailable')
            expected=int(counters[0].split(': ',1)[1])+1
            self.adb('shell','input','tap',str((x1+x2)//2),str((y1+y2)//2))
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                observed=ET.fromstring(self.tree())
                if any(node.get('text')=='Counter: '+str(expected) for node in observed.iter('node')):
                    return {'input_sent':True,'observed_counter':expected,'outcome_requires_observation':False},[]
            raise ValueError('fixture input outcome not observed; do not replay')
        if method=='fixture.screen':
            raw=self.adb('exec-out','screencap','-p')
            if not raw.startswith(b'\x89PNG\r\n\x1a\n'): raise ValueError('invalid screenshot')
            return {'format':'png'},[('screenshot',raw)]
        if method=='fixture.logs':
            raw=self.adb('logcat','-d','-t','500','-s','ARTEX_FIXTURE:I','*:S')
            return {'filtered':True,'maximum_lines':500},[('log',raw)]
        if method=='fixture.reset':
            self.adb('shell','am','force-stop',PACKAGE)
            self.adb('shell','pm','clear',PACKAGE)
            return {'fixture_data_cleared':True,'full_guest_reset':False},[]
        if method=='fixture.stop':
            self.adb('shell','am','force-stop',PACKAGE)
            return {'stopped':True},[]
        raise ValueError('operation unavailable')


class Remote:
    def __init__(self,config):
        config=Path(config)
        if config.is_symlink() or config.stat().st_mode&0o077: raise ValueError('private config required')
        data=json.loads(config.read_text())
        if set(data)!={'origin','session_id','token'}: raise ValueError('invalid worker config')
        self.sid=opaque(data['session_id']); self.token=data['token']
        parsed=urllib.parse.urlsplit(data['origin'])
        # HTTP is allowed only over already-encrypted private Tailscale/loopback.
        import ipaddress
        try:
            ip=ipaddress.ip_address(parsed.hostname)
            private=ip.is_loopback or ip in ipaddress.ip_network('100.64.0.0/10')
        except (ValueError,TypeError): private=False
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ('','/') or parsed.query or parsed.fragment:
            raise ValueError('invalid controller origin')
        if parsed.scheme=='http' and not private: raise ValueError('unencrypted non-tailnet origin denied')
        if not isinstance(self.token,str) or len(self.token)<40 or any(c.isspace() for c in self.token): raise ValueError('invalid worker token')
        self.origin=data['origin'].rstrip('/')
        self.http=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def request(self,action,value=None,raw=None,kind=None):
        body=json.dumps(value).encode() if raw is None else raw
        path='/v1/worker/'+self.sid+'/'+action
        headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'}
        method='POST'
        if raw is not None:
            path+='/'+kind; method='PUT'; headers['Content-Type']='application/octet-stream'
            headers['X-Content-SHA256']=hashlib.sha256(raw).hexdigest()
        request=urllib.request.Request(self.origin+path,body,headers,method=method)
        with self.http.open(request,timeout=40) as response:
            data=response.read(65537)
            if len(data)>65536: raise ValueError('controller output capacity')
            return json.loads(data)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config',required=True)
    parser.add_argument('--serial',default='emulator-5554')
    parser.add_argument('--seconds',type=int,default=1200)
    args=parser.parse_args(); os.umask(0o077)
    if not 1<=args.seconds<=18000: raise ValueError('invalid job deadline')
    remote=Remote(args.config); android=AndroidFixture(args.serial)
    heartbeat_stop=threading.Event()
    def heartbeat():
        while not heartbeat_stop.wait(15):
            try: remote.request('event',{'kind':'heartbeat','body':{'fixture_only':True}})
            except Exception: pass
    threading.Thread(target=heartbeat,daemon=True).start()
    deadline=time.monotonic()+args.seconds
    while time.monotonic()<deadline:
        # Claim is deliberately not retried after an uncertain transport outcome.
        claim=remote.request('claim',{})
        if claim.get('stop'): break
        operation=claim.get('operation')
        if not operation:
            remote.request('event',{'kind':'heartbeat','body':{'fixture_only':True}})
            time.sleep(2); continue
        identity=opaque(operation['operation_id'])
        try:
            result,blobs=android.execute(operation['method'],operation['params'])
            evidence=[remote.request('blob',raw=raw,kind=kind) for kind,raw in blobs]
            outcome={'operation_id':identity,'state':'succeeded','result':{'observation':result,'evidence':evidence,'fixture_only':True}}
        except Exception:
            outcome={'operation_id':identity,'state':'failed','result':{'error':'fixture action failed; outcome may be partial','fixture_only':True,'failure_category':'fixture_action'}}
        # A failed completion acknowledgement must not cause action replay.
        remote.request('complete',outcome)
        if operation['method']=='fixture.stop':
            heartbeat_stop.set(); break

if __name__=='__main__':
    try: main()
    except Exception: raise SystemExit('Private Android fixture worker stopped; details withheld') from None
