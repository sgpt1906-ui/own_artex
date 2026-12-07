#!/usr/bin/env python3
"""Private, atomic sample import primitive. No content parser or execution.

Trusted controller use only. Not a web endpoint, permission grant or readiness
claim. Imports only an explicitly selected regular file beneath a fixed workspace.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import time
import uuid


class QuarantineError(ValueError): pass


def opaque(value):
    try:
        parsed = uuid.UUID(value)
        if parsed.version != 4 or str(parsed) != value: raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise QuarantineError('invalid opaque sample ID') from None
    return value


def workspace_file(root, relative):
    """Open beneath a fixed root using directory FDs; do not follow symlinks."""
    if not isinstance(relative,str) or not relative or '\\' in relative or relative.startswith('/'):
        raise QuarantineError('invalid workspace selection')
    parts = relative.split('/')
    if any(part in ('','.','..') for part in parts): raise QuarantineError('invalid workspace selection')
    root = Path(root)
    if not root.is_absolute() or any(p.is_symlink() for p in (root,*root.parents)):
        raise QuarantineError('invalid workspace root')
    current = os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            following = os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
            os.close(current); current = following
        fd = os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=current)
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            os.close(fd)
            raise QuarantineError('selected file must be a regular non-hardlinked file')
        return os.fdopen(fd,'rb'), info
    finally: os.close(current)


class Store:
    def __init__(self,directory,max_file_bytes=512*1024**2,max_store_bytes=4*1024**3,max_samples=10000):
        self.root = Path(directory)
        if not self.root.is_absolute() or any(p.is_symlink() for p in (self.root,*self.root.parents)):
            raise QuarantineError('invalid quarantine path')
        self.root.mkdir(mode=0o700,exist_ok=True)
        info = self.root.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise QuarantineError('quarantine must be private and owned by the controller')
        if type(max_file_bytes) is not int or type(max_store_bytes) is not int or not 0 < max_file_bytes <= max_store_bytes:
            raise QuarantineError('invalid storage policy')
        if type(max_samples) is not int or not 1 <= max_samples <= 1000000:
            raise QuarantineError('invalid object capacity')
        self.max_file, self.max_store, self.max_samples = max_file_bytes,max_store_bytes,max_samples

    def import_file(self,workspace,relative):
        import fcntl
        source, before = workspace_file(workspace,relative)
        with source:
            if before.st_size > self.max_file: raise QuarantineError('file exceeds configured storage policy')
            lock_fd = os.open(self.root/'.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
            with os.fdopen(lock_fd,'wb') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                # Include staged/orphaned payloads in backpressure accounting.
                objects = [p for p in self.root.iterdir() if p.is_dir() or p.is_symlink()]
                if len(objects) >= self.max_samples: raise QuarantineError('quarantine object capacity')
                used = sum(p.stat().st_size for p in self.root.glob('*/*') if p.is_file() and not p.is_symlink())
                if used+before.st_size+4096 > self.max_store: raise QuarantineError('quarantine storage pressure')
                sid = str(uuid.uuid4())
                staging = self.root/('.part-'+sid)
                staging.mkdir(mode=0o700)
                try:
                    digest, count = hashlib.sha256(),0
                    fd = os.open(staging/'payload',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,'wb') as target:
                        while True:
                            chunk = source.read(1024*1024)
                            if not chunk: break
                            count += len(chunk)
                            if count > self.max_file or used+count+4096 > self.max_store:
                                raise QuarantineError('quarantine storage pressure')
                            digest.update(chunk); target.write(chunk)
                        target.flush(); os.fchmod(target.fileno(),0o400)
                        os.fsync(target.fileno())
                    after = os.fstat(source.fileno())
                    if (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) != (after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or count != before.st_size:
                        raise QuarantineError('source changed during import')
                    name = relative.split('/')[-1]
                    if len(name.encode('utf-8',errors='surrogatepass')) > 1024:
                        raise QuarantineError('display name exceeds policy')
                    metadata = {'version':1,'sample_id':sid,'length':count,'sha256':digest.hexdigest(),
                                'original_name':name,'created_at':int(time.time())}
                    fd = os.open(staging/'metadata.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                    with os.fdopen(fd,'w') as target:
                        json.dump(metadata,target); target.flush(); os.fsync(target.fileno())
                    fd = os.open(staging,os.O_RDONLY|os.O_DIRECTORY)
                    try: os.fsync(fd)
                    finally: os.close(fd)
                    os.rename(staging,self.root/sid)
                    fd = os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
                    try: os.fsync(fd)
                    finally: os.close(fd)
                    return metadata
                except Exception:
                    shutil.rmtree(staging,ignore_errors=True)
                    raise

    def item(self,sample_id):
        directory = self.root/opaque(sample_id)
        if directory.is_symlink(): raise QuarantineError('invalid stored sample')
        fd = os.open(directory/'metadata.json',os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'r') as source:
            raw = source.read(8193)
        if len(raw)>8192: raise QuarantineError('invalid stored metadata')
        data = json.loads(raw)
        if not isinstance(data,dict) or set(data) != {'version','sample_id','length','sha256','original_name','created_at'}:
            raise QuarantineError('invalid stored metadata')
        if data['version'] != 1 or data['sample_id'] != sample_id or type(data['length']) is not int or not 0 <= data['length'] <= self.max_file or not isinstance(data['sha256'],str) or not re.fullmatch('[0-9a-f]{64}',data['sha256']):
            raise QuarantineError('invalid stored metadata')
        path = directory/'payload'
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size != data['length'] or info.st_mode & 0o077:
            raise QuarantineError('invalid stored payload')
        return data,path

    def save_report(self,sample_id,report):
        import fcntl
        metadata,_ = self.item(sample_id)
        raw = json.dumps(report,allow_nan=False,sort_keys=True).encode()
        if len(raw)>2*1024**2: raise QuarantineError('report capacity exceeded')
        lock_fd = os.open(self.root/'.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        with os.fdopen(lock_fd,'wb') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            files = [p for p in self.root.glob('*/*') if p.is_file() and not p.is_symlink()]
            if sum(p.stat().st_size for p in files)+len(raw)>self.max_store:
                raise QuarantineError('quarantine storage pressure')
            if sum(p.name.startswith(('analysis-','.analysis-')) for p in files)>=self.max_samples*10:
                raise QuarantineError('report object capacity')
            identity = str(uuid.uuid4())
            path = self.root/metadata['sample_id']/('analysis-'+identity+'.json')
            staging = path.with_name('.'+path.name+'.tmp')
            fd = os.open(staging,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                with os.fdopen(fd,'wb') as target:
                    target.write(raw); target.flush(); os.fsync(target.fileno())
                os.rename(staging,path)
                fd = os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(fd)
                finally: os.close(fd)
            except Exception:
                staging.unlink(missing_ok=True)
                raise
            return {'report_id':identity,'sha256':hashlib.sha256(raw).hexdigest(),'length':len(raw)}
