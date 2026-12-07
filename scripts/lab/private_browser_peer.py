#!/usr/bin/env python3
"""Independent owned Chromium peer, no samples or production state."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.request

from private_browser_context import context,tailnet_ipv4,PORT
from runtime_registration_test import APP_IMAGE,command

PHASE='private-peer-context'
def main():
    global PHASE
    values=context()
    status=json.loads(command('tailscale','status','--json').stdout)
    dns=status.get('Self',{}).get('DNSName','').rstrip('.')
    if '.' not in dns:raise ValueError('tailnet DNS context required')
    host=values['host']+'.'+dns.split('.',1)[1]
    PHASE='private-peer-resolve'
    deadline=time.monotonic()+600;origin=None
    while time.monotonic()<deadline:
        try:origin='http://'+tailnet_ipv4(socket.gethostbyname(host))+':'+str(PORT);break
        except (OSError,ValueError):time.sleep(2)
    if not origin:raise ValueError('run-scoped host unavailable')
    # Refuse HTTP proxy/redirect credential forwarding. The fixed IP is checked
    # in the tailnet range and never falls back to public DNS or a public URL.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args):return None
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def request(path,body,token=None):
        headers={'Content-Type':'application/json'}
        if token:headers['Authorization']='Bearer '+token
        req=urllib.request.Request(origin+path,json.dumps(body).encode(),headers,method='POST')
        with client.open(req,timeout=15) as reply:
            raw=reply.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError('bounded peer response required')
            return json.loads(raw)
    PHASE='private-peer-auth'
    token=None
    while time.monotonic()<deadline:
        try:
            token=request('/api/auth/login',{'username':'ARTEX','password':values['password']})['token'];break
        except Exception:time.sleep(3)
    del values['password']
    if not token:raise ValueError('fresh owned application unavailable')
    PHASE='private-peer-evidence'
    sid=values['session_id'];evidence=None
    while time.monotonic()<deadline:
        try:
            catalog=request('/api/lab/sessions/'+sid+'/artifacts',{'after':'','kind':None},token)
            files=[row for row in catalog['artifacts'] if row['kind']=='file']
            if len(files)==1:
                file=files[0];evidence={'session_id':sid,'file_blob_id':file['blob_id'],'file_sha256':file['sha256']};break
        except Exception:pass
        time.sleep(3)
    if not evidence:raise ValueError('owned evidence seed unavailable')
    PHASE='private-peer-browser'
    fixture=Path(__file__).with_name('analysis_browser_fixture.cjs').resolve()
    result=command('docker','run','--rm','-i','--network','host','--security-opt','no-new-privileges:true',
                   '--memory','2g','--cpus','2','--pids-limit','256','--user','10001:10001',
                   '-v',str(fixture)+':/fixture.cjs:ro','--entrypoint','node',APP_IMAGE,'/fixture.cjs',
                   input=json.dumps({'token':token,'evidence':evidence,'origin':origin}).encode(),timeout=180)
    print('::notice title=Independent private browser fixture::'+result.stdout.decode().strip())
    print('PASS: separate GitHub-hosted peer, private HTTP actual ARTEX UI and evidence checks; no submitted execution, HTTPS, phone or isolated-ACL proof')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        for line in getattr(exc,'stderr',b'').decode(errors='replace').splitlines():
            if line.startswith('::error title=Current-source browser fixture::'):print(line[:400])
        print('::error title=Independent private browser fixture::phase='+PHASE+' failed; private credentials, origin and page data withheld',flush=True)
        raise SystemExit(1)
