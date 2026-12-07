#!/usr/bin/env python3
"""Offline private UNIX-to-COM1 Windows guest protocol. BUILD ONLY.

No TCP listener, shared directory, SSH/WinRM, host shell or credential forwarding.
Only reviewed fixed guest methods. Calls with side effects are never retried;
transport failure means ambiguous outcome. This is not containment proof.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import threading
import uuid

from guest_protocol import decode
from quarantine import opaque

READ_METHODS=frozenset(('guest.hello','guest.status','guest.processes','guest.logs','guest.screen','guest.ui','guest.file.read','guest.files'))
WRITE_METHODS=frozenset(('guest.sample.begin','guest.sample.chunk','guest.sample.commit','guest.sample.launch',
                         'guest.process.stop','guest.file.capture','guest.input.click','guest.input.text','guest.input.key','guest.shutdown'))
MAX_FRAME=1024*1024

class GuestOutcomeAmbiguous(Exception):pass


class WindowsGuest:
    def __init__(self,directory,token_file):
        self.root=Path(directory);token_file=Path(token_file)
        if not self.root.is_absolute() or any(p.is_symlink() for p in (self.root,*self.root.parents)):
            raise ValueError('fixed private guest root required')
        info=self.root.stat()
        if info.st_uid!=os.getuid() or info.st_mode&0o077:raise ValueError('private owned guest root required')
        info=token_file.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.getuid():
            raise ValueError('private guest-only token required')
        self.token=token_file.read_text().strip()
        if not 40<=len(self.token)<=256 or any(c.isspace() for c in self.token):raise ValueError('invalid guest token')
        manifest=json.loads(token_file.with_name('manifest.json').read_text())
        self.expected_agent=manifest['agent_sha256'];self.protocol_matched=False
        self.lock=threading.Lock()

    def call(self,method,params,operation_id=None,timeout=60):
        if method not in READ_METHODS|WRITE_METHODS or not isinstance(params,dict):raise ValueError('unsupported guest method')
        if method in WRITE_METHODS and not self.protocol_matched:self.hello()
        identity=opaque(operation_id) if operation_id is not None else str(uuid.uuid4())
        frame=json.dumps({'version':1,'id':identity,'method':method,'params':params,'token':self.token},allow_nan=False).encode()+b'\n'
        if len(frame)>MAX_FRAME:raise ValueError('guest frame capacity')
        path=self.root/'guest-agent.sock';info=path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.getuid():raise ValueError('private UNIX guest socket required')
        # One command at a time; no blind reconnect/replay on a broken stream.
        with self.lock,socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            sent=False
            try:
                connection.connect(str(path));sent=True;connection.sendall(frame)
                with connection.makefile('rb') as stream:
                    raw=stream.readline(MAX_FRAME+1)
                if not raw.endswith(b'\n') or len(raw)>MAX_FRAME:raise ValueError('guest response framing')
                response=decode(raw,MAX_FRAME)
                if not isinstance(response,dict) or response.get('version')!=1 or response.get('id')!=identity:
                    raise ValueError('guest response identity')
                if response.get('ok') is not True:raise ValueError('guest rejected operation')
                result=response.get('result')
                if not isinstance(result,dict):raise ValueError('guest result schema')
                return result
            except (OSError,ValueError):
                if sent and method in WRITE_METHODS:raise GuestOutcomeAmbiguous('guest side-effect outcome uncertain; do not replay') from None
                raise ValueError('private guest observation unavailable') from None

    def hello(self):
        value=self.call('guest.hello',{})
        if value.get('agent_sha256')!=self.expected_agent or value.get('ordinary_user') is not True or value.get('network_listener') is not False:
            raise ValueError('guest agent protocol/version mismatch')
        # This is version negotiation, NOT remote attestation or containment proof.
        self.protocol_matched=True
        return value

    def stage_sample(self,path,sha256,operation_ids):
        path=Path(path)
        if not path.is_absolute() or any(p.is_symlink() or bool(getattr(p.lstat(),'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0)) for p in (path,*path.parents)):
            raise ValueError('fixed non-reparse quarantined payload required')
        checked=path.lstat()
        flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)|getattr(os,'O_BINARY',0)
        fd=os.open(path,flags)
        with os.fdopen(fd,'rb') as source:
            before=os.fstat(source.fileno());size=before.st_size;digest=hashlib.sha256()
            if (checked.st_dev,checked.st_ino)!=(before.st_dev,before.st_ino):
                raise ValueError('quarantined payload identity changed before opening')
            if not stat.S_ISREG(before.st_mode) or not 1<=size<=512*1024**2:raise ValueError('bounded regular quarantined payload required')
            for chunk in iter(lambda:source.read(1024**2),b''):digest.update(chunk)
            if digest.hexdigest()!=sha256:raise ValueError('staged payload digest mismatch')
            chunks=(size+65535)//65536
            if not isinstance(operation_ids,list) or len(operation_ids)!=chunks+2 or len(set(operation_ids))!=len(operation_ids):
                raise ValueError('distinct stable transfer operation identities required')
            for identity in operation_ids:opaque(identity)
            transfer=self.call('guest.sample.begin',{'length':size,'sha256':sha256},operation_ids[0])
            transfer_id=opaque(transfer['transfer_id']);offset=0;source.seek(0);sent=hashlib.sha256()
            for index in range(chunks):
                raw=source.read(min(65536,size-offset))
                if not raw:raise GuestOutcomeAmbiguous('host payload changed during guest staging; no commit or replay')
                sent.update(raw)
                reply=self.call('guest.sample.chunk',{'transfer_id':transfer_id,'offset':offset,'base64':base64.b64encode(raw).decode()},operation_ids[index+1])
                offset+=len(raw)
                if reply.get('offset')!=offset:raise GuestOutcomeAmbiguous('guest transfer cursor mismatch; no replay')
            after=os.fstat(source.fileno())
            if sent.hexdigest()!=sha256 or (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                raise GuestOutcomeAmbiguous('host payload changed during guest staging; no commit or replay')
            result=self.call('guest.sample.commit',{'transfer_id':transfer_id},operation_ids[-1])
            if result.get('sample_id')!=transfer_id or result.get('sha256')!=sha256 or result.get('length')!=size or result.get('executed') is not False:
                raise GuestOutcomeAmbiguous('guest staged sample acknowledgement mismatch; no replay')
            return result

    def download(self,file_id,maximum=32*1024**2):
        opaque(file_id);result=bytearray();offset=0;expected=None;digest=None
        while expected is None or offset<expected:
            reply=self.call('guest.file.read',{'file_id':file_id,'offset':offset})
            size=reply.get('length');sha=reply.get('sha256')
            if type(size) is not int or not 0<=size<=maximum or not isinstance(sha,str) or len(sha)!=64:
                raise ValueError('guest evidence metadata invalid')
            if expected is None:expected=size;digest=sha
            if size!=expected or sha!=digest or reply.get('offset')!=offset:raise ValueError('guest evidence changed')
            raw=base64.b64decode(reply['base64'],validate=True)
            if len(raw)>65536 or offset+len(raw)>expected or (not raw and offset<expected):raise ValueError('guest evidence cursor invalid')
            result.extend(raw);offset+=len(raw)
        if hashlib.sha256(result).hexdigest()!=digest:raise ValueError('guest evidence hash mismatch')
        return bytes(result)
