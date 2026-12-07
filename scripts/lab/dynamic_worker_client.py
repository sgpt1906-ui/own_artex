"""Portable session-only remote worker client; no dispatch/storage authority."""
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import urllib.parse
import urllib.request

from client import NoRedirect
from guest_protocol import decode
from quarantine import opaque


class DynamicRemote:
    def __init__(self, config):
        path=Path(config);info=path.lstat()
        if (not path.is_absolute() or any(p.is_symlink() or bool(getattr(p.lstat(),'st_file_attributes',0)&0x400) for p in (path,*path.parents))
                or not path.is_file() or info.st_nlink!=1 or info.st_size>8192
                or (os.name!='nt' and info.st_mode&0o077)):
            raise ValueError('private scoped worker configuration required')
        with path.open('rb') as source:raw=source.read(8193)
        if len(raw)>8192:raise ValueError('worker configuration capacity')
        value=json.loads(raw)
        if not isinstance(value,dict) or set(value)!={'origin','session_id','token','profile','source_sha','boundary_review'}:
            raise ValueError('exact dynamic worker configuration required')
        self.sid=opaque(value['session_id']);self.profile=value['profile'];self.token=value['token']
        if self.profile not in ('android-offline','android-network','windows-host') or not isinstance(self.token,str) or not 40<=len(self.token)<=256 or any(c.isspace() for c in self.token):
            raise ValueError('scoped dynamic profile/token required')
        for key,size in (('source_sha',40),('boundary_review',64)):
            if not isinstance(value[key],str) or len(value[key])!=size or any(c not in '0123456789abcdef' for c in value[key]):raise ValueError('fixed reviewed worker source required')
        self.source_sha=value['source_sha'];self.boundary_review=value['boundary_review']
        origin=urllib.parse.urlsplit(value['origin'])
        try:private=ipaddress.ip_address(origin.hostname) in ipaddress.ip_network('100.64.0.0/10')
        except (ValueError,TypeError):private=False
        if (origin.scheme!='http' or not private or origin.port!=8793 or origin.username or origin.password
                or origin.path not in ('','/') or origin.query or origin.fragment):
            raise ValueError('fixed encrypted-tailnet worker gateway required')
        self.origin=value['origin'].rstrip('/')
        self.http=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())

    def request(self, action, value=None, *, raw=None, kind=None):
        if action not in ('describe','read','heartbeat','claim','complete','blob'):
            raise ValueError('fixed worker action required')
        path='/v1/dynamic-worker/'+self.sid+'/'+action
        body=json.dumps(value or {},allow_nan=False).encode() if raw is None else raw
        method='POST';headers={'Authorization':'Bearer '+self.token,'Content-Type':'application/json'}
        if raw is not None:
            if action!='blob' or kind not in ('screenshot','log','ui-tree','file','manifest','report') or len(raw)>32*1024**2:
                raise ValueError('bounded private artifact required')
            path+='/'+kind;method='PUT';headers['Content-Type']='application/octet-stream'
            headers['X-Content-SHA256']=hashlib.sha256(raw).hexdigest()
        request=urllib.request.Request(self.origin+path,body,headers,method=method)
        with self.http.open(request,timeout=40) as response:
            result=response.read(512*1024+1)
            if len(result)>512*1024:raise ValueError('worker response capacity')
            value=decode(result,512*1024)
            if not isinstance(value,dict):raise ValueError('fixed worker response object required')
            return value

    def download_sample(self, metadata, destination):
        if not isinstance(metadata,dict) or set(metadata)!={'sample_id','length','sha256'}:
            raise ValueError('fixed sample metadata required')
        opaque(metadata['sample_id']);length=metadata['length'];digest=metadata['sha256']
        if type(length) is not int or not 1<=length<=512*1024**2 or not isinstance(digest,str) or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('bounded sample identity required')
        destination=Path(destination)
        if not destination.is_absolute() or destination.exists() or any(p.is_symlink() for p in destination.parents):raise ValueError('fresh private payload path required')
        offset=0;actual=hashlib.sha256()
        try:
            with destination.open('xb') as target:
                while offset<length:
                    reply=self.request('read',{'offset':offset})
                    if reply.get('offset')!=offset or reply.get('length')!=length or reply.get('sha256')!=digest:
                        raise ValueError('sample ingress identity changed')
                    raw=base64.b64decode(reply['base64'],validate=True)
                    if not raw or len(raw)>256*1024 or offset+len(raw)>length:raise ValueError('sample ingress cursor rejected')
                    target.write(raw);actual.update(raw);offset+=len(raw)
                target.flush();os.fsync(target.fileno())
            if actual.hexdigest()!=digest:raise ValueError('sample ingress digest mismatch')
            destination.chmod(0o400)
            return destination
        except Exception:
            try:destination.unlink()
            except FileNotFoundError:pass
            raise
