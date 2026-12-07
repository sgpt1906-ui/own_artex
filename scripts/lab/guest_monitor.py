#!/usr/bin/env python3
"""Private local QMP observability only; no arbitrary monitor/guest commands.

A building block for the gated Windows primitive, not a validated Windows lab.
Does not connect to TCP, start a guest, install media or expose credentials.
"""
import json
import os
from pathlib import Path
import socket
import stat
import uuid

from quarantine import opaque

MAX_MESSAGE=256*1024

class GuestMonitor:
    def __init__(self,directory,timeout=10):
        self.root=Path(directory)
        if not self.root.is_absolute() or self.root.is_symlink() or any(p.is_symlink() for p in self.root.parents):
            raise ValueError('private local guest directory required')
        mode=self.root.stat()
        if mode.st_uid!=os.getuid() or mode.st_mode&0o077: raise ValueError('private owned guest directory required')
        if type(timeout) not in (int,float) or not 0<timeout<=60:raise ValueError('bounded monitor RPC timeout required')
        self.timeout=timeout

    def command(self,name,arguments=None):
        if name not in ('query-status','screendump','system_powerdown','quit'):
            raise ValueError('unsupported guest monitor operation')
        if name=='screendump':
            if not isinstance(arguments,dict) or set(arguments)!={'filename','format'} or arguments['format']!='ppm':
                raise ValueError('fixed private screenshot arguments required')
            target=Path(arguments['filename'])
            if target.parent!=self.root or not target.name.startswith('screen-') or not target.name.endswith('.ppm'):
                raise ValueError('private generated screenshot path required')
            opaque(target.name[7:-4])
            if target.exists() or target.is_symlink():raise ValueError('fresh private screenshot path required')
        elif arguments not in (None,{}):raise ValueError('guest monitor operation accepts no arguments')
        path=self.root/'qmp.sock'; info=path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid(): raise ValueError('private local monitor socket required')
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout); connection.connect(str(path))
            with connection.makefile('rwb',buffering=0) as stream:
                def read():
                    raw=stream.readline(MAX_MESSAGE+1)
                    if len(raw)>MAX_MESSAGE or not raw.endswith(b'\n'): raise ValueError('invalid bounded monitor response')
                    value=json.loads(raw)
                    if not isinstance(value,dict): raise ValueError('invalid monitor envelope')
                    return value
                def execute(method,args=None):
                    identity=str(uuid.uuid4())
                    request={'execute':method,'id':identity}
                    if args is not None: request['arguments']=args
                    stream.write(json.dumps(request).encode()+b'\n')
                    for _ in range(64):
                        response=read()
                        if response.get('id')!=identity: continue
                        if 'error' in response or 'return' not in response: raise ValueError('guest monitor operation rejected')
                        return response['return']
                    raise ValueError('monitor event budget exhausted')
                if 'QMP' not in read(): raise ValueError('missing monitor greeting')
                execute('qmp_capabilities')
                return execute(name,arguments)

    def status(self):
        value=self.command('query-status')
        if not isinstance(value,dict) or type(value.get('running')) is not bool or not isinstance(value.get('status'),str):
            raise ValueError('invalid guest status')
        return {'running':value['running'],'status':value['status'][:64]}

    def screenshot(self):
        # QEMU writes PPM locally. Never permit caller-chosen output paths.
        path=self.root/('screen-'+str(uuid.uuid4())+'.ppm')
        self.command('screendump',{'filename':str(path),'format':'ppm'})
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or not 8<=info.st_size<=64*1024**2:
            raise ValueError('invalid private screenshot')
        with path.open('rb') as image:
            if image.read(2)!=b'P6': raise ValueError('invalid screenshot encoding')
        path.chmod(0o600)
        return path

    def powerdown(self): return self.command('system_powerdown')
    def terminate(self): return self.command('quit')
