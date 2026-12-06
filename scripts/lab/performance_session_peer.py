#!/usr/bin/env python3
"""Read-only authenticated independent peer check of one owner-started session.

No sample uploads, conversations, tasks, cancellations, worker requests or state
exports. The admin password and JWT stay in memory/stdin and are never printed.
"""
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import time
import urllib.request
import urllib.error
from broker import GitHub,NoRedirect
from runtime_registration_test import command,APP_IMAGE

PHASE='parent-validation'
def main():
    global PHASE
    parent_id=os.environ.get('ARTEX_SESSION_PARENT','')
    if not re.fullmatch(r'[1-9][0-9]{0,19}',parent_id):raise ValueError('fixed parent required')
    repository=os.environ.get('GITHUB_REPOSITORY','')
    if repository!='sgpt1906-ui/own_artex' or os.environ.get('GITHUB_ACTOR')!='sgpt1906-ui':raise ValueError('owner required')
    token=os.environ.pop('ARTEX_PARENT_READ_TOKEN','')
    status,parent=GitHub(repository,'',token)._request('GET','/actions/runs/'+parent_id);del token
    if (status!=200 or parent.get('path')!='.github/workflows/run-artex.yml' or parent.get('status')!='in_progress'
            or parent.get('event')!='workflow_dispatch' or parent.get('actor',{}).get('login')!='sgpt1906-ui'):
        raise ValueError('running owner session parent required')
    password=os.environ.pop('ARTEX_ADMIN_PASSWORD','')
    if not password:raise ValueError('configured login required')
    status=json.loads(command('tailscale','status','--json').stdout)
    dns=status.get('Self',{}).get('DNSName','').rstrip('.')
    if not re.fullmatch(r'[a-zA-Z0-9.-]+',dns) or '.' not in dns:raise ValueError('private DNS context required')
    hostname='artex-p'+parent_id+'-http.'+dns.split('.',1)[1]
    client=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    PHASE='private-session-readiness';deadline=time.monotonic()+180;origin=None;jwt=None
    diagnosis={'private_address_resolved':False,'tcp80_connected':False,'http_status':None,'last_failure':None}
    def request(path,body=None,auth=None):
        headers={'Content-Type':'application/json','Host':hostname}
        if auth:headers['Authorization']='Bearer '+auth
        req=urllib.request.Request(origin+path,None if body is None else json.dumps(body).encode(),headers,method='GET' if body is None else 'POST')
        with client.open(req,timeout=15) as reply:
            raw=reply.read(1024*1024+1)
            if len(raw)>1024*1024:raise ValueError('bounded private response required')
            return json.loads(raw)
    while time.monotonic()<deadline:
        try:
            address=ipaddress.ip_address(socket.gethostbyname(hostname))
            if address.version!=4 or address not in ipaddress.ip_network('100.64.0.0/10'):raise ValueError('private session address required')
            diagnosis['private_address_resolved']=True
            origin='http://'+str(address)
            with socket.create_connection((str(address),80),timeout=5):diagnosis['tcp80_connected']=True
            jwt=request('/api/auth/login',{'username':'ARTEX','password':password})['token'];break
        except urllib.error.HTTPError as exc:
            diagnosis['http_status']=exc.code;diagnosis['last_failure']='http'
            if exc.code in (401,403):break
            time.sleep(5)
        except Exception as exc:
            diagnosis['last_failure']=type(exc).__name__;time.sleep(5)
    del password
    print('::notice title=Live peer ingress diagnosis::'+json.dumps(diagnosis,sort_keys=True))
    if not jwt:raise ValueError('private session login unavailable')
    print('::notice title=Live peer authentication::'+json.dumps({'authenticated':True,'serve_hostname_header':True}))
    PHASE='live-capability-contract'
    capabilities=None;cap_deadline=min(deadline,time.monotonic()+120);diagnosed=False
    while time.monotonic()<cap_deadline:
        try:
            value=request('/api/lab/capabilities',{},jwt)
            if not diagnosed:
                print('::notice title=Live peer capability diagnosis::'+json.dumps({'performance_agent':value.get('analysis_agent_key')=='binary_mobile_performance','performance_policy':value.get('execution_operator_policy')=='disposable-performance','network_android_admitted':'android-network' in value.get('dynamic_admission_profiles',[]),'windows_admitted':'windows-host' in value.get('dynamic_admission_profiles',[]),'dynamic_allocator_active':value.get('dynamic_allocator_active') is True,'plan_engine_active':value.get('deterministic_plan_engine') is True},sort_keys=True));diagnosed=True
            if (value.get('analysis_agent_key')=='binary_mobile_performance'
                    and value.get('execution_operator_policy')=='disposable-performance'
                    and value.get('dynamic_admission_profiles')==['android-network','windows-host']
                    and value.get('dynamic_allocator_active') is True
                    and value.get('deterministic_plan_engine') is True):capabilities=value;break
        except Exception:pass
        time.sleep(5)
    if capabilities is None:raise ValueError('active production performance allocation not verified')
    agents=request('/api/agents',auth=jwt)
    rows=agents.get('agents',[]) if isinstance(agents,dict) else agents
    if not isinstance(rows,list) or not any(row.get('key')=='binary_mobile_performance' for row in rows):raise ValueError('performance agent unavailable')
    PHASE='independent-browser'
    script=Path(__file__).with_name('performance_session_peer.cjs').resolve()
    result=command('docker','run','--rm','-i','--network','host','--security-opt','no-new-privileges:true',
        '--user','10001:10001','--memory','2g','--cpus','2','--pids-limit','256',
        '-v',str(script)+':/peer.cjs:ro','--entrypoint','node',APP_IMAGE,'/peer.cjs',
        input=json.dumps({'origin':'http://'+hostname,'address':str(address),'token':jwt}).encode(),timeout=180)
    print('::notice title=Live session independent peer::'+result.stdout.decode().strip())
    print('PASS: current-source restored live session, private authenticated independent peer/browser, performance agent and active network Android/Windows allocator; read-only, not phone proof')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('::error title=Live session independent peer::phase='+PHASE+' failed ('+type(exc).__name__+'); private credentials, origin and state withheld',flush=True)
        raise SystemExit(1)
