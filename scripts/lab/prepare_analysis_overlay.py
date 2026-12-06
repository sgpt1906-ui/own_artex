#!/usr/bin/env python3
"""Trusted root-only opt-in live-session overlay materializer. BUILD ONLY.

Writes credentials with distinct ownership, merges with an existing resolved
preflight-broker overlay when present, and leaves activation to the workflow.
Never starts Docker, registers agents or transfers Drive/PAT into containers.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import re
import shutil
import subprocess


def write(path,value,uid,raw=False):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as output:
        output.write(value if raw else json.dumps(value))
        output.flush();os.fsync(output.fileno());os.fchown(output.fileno(),uid,uid)


from performance_policy import enabled as performance_enabled

def prepare(runtime,state,workspace,compose,output,enable_plans=False,worker_gateway='none',static_plan_tools=False,dynamic_mode='none'):
    performance=performance_enabled()
    if os.geteuid()!=0:raise ValueError('trusted root bootstrap required')
    if worker_gateway not in ('none','static','fixture','both','dynamic','all'):raise ValueError('fixed worker gateway mode required')
    if static_plan_tools and not enable_plans:raise ValueError('static plan tools require explicit plan engine')
    if dynamic_mode not in ('none','android','windows','both','android-network','network-both'):raise ValueError('explicit dynamic mode required')
    dynamic_profiles=[]
    if dynamic_mode!='none':
        if not enable_plans or worker_gateway not in ('dynamic','all'):raise ValueError('dynamic plans and dedicated worker gateway required')
        sha=os.environ.get('GITHUB_SHA','')
        if not re.fullmatch('[0-9a-f]{40}',sha) or (not performance and (os.environ.get('ARTEX_DYNAMIC_REVIEWED_SHA')!=sha or os.environ.get('ARTEX_WORKER_INGRESS_REVIEWED_SHA')!=sha or os.environ.get('ARTEX_WORKER_ACL_REVIEWED')!='true')):
            raise ValueError('exact dynamic source/ingress and independent ACL review required')
        if dynamic_mode in ('android-network','network-both'):
            if not performance:raise ValueError('network profile requires explicit performance policy')
            dynamic_profiles.append('android-network')
        if dynamic_mode in ('android','both'):dynamic_profiles.append('android-offline')
        if dynamic_mode in ('windows','both','network-both'):
            if not performance and os.environ.get('ARTEX_WINDOWS_HOST_RISK_ACCEPTED')!='true':raise ValueError('explicit unisolated Windows host risk acceptance required')
            dynamic_profiles.append('windows-host')
    runtime,state,workspace,output=map(Path,(runtime,state,workspace,output))
    for path in (runtime,state,workspace,output):
        if not path.is_absolute() or any(parent.is_symlink() for parent in (path,*path.parents)):
            raise ValueError('fixed absolute non-symlink paths required')
    if runtime.exists() or output.exists():raise ValueError('fresh private runtime required')
    if not state.is_dir() or not workspace.is_dir():raise ValueError('restored state and authorized workspace required')
    # Host users can traverse only; container bind mounts expose individual
    # files directly, not this directory. UID checks remain on each file/state.
    runtime.mkdir(mode=0o711);os.chmod(runtime,0o711)
    for parent,dirs,files in os.walk(state,followlinks=False):
        os.chown(parent,10002,10002);os.chmod(parent,0o700)
        for name in dirs:
            if (Path(parent)/name).is_symlink():raise ValueError('symlink in restored state')
        for name in files:
            item=Path(parent)/name
            if item.is_symlink() or not item.is_file():raise ValueError('invalid restored object')
            os.chown(item,10002,10002);os.chmod(item,0o400 if name=='payload' else 0o600)
    token=secrets.token_urlsafe(48)
    write(runtime/'controller.json',{'caller_token':token,'workers':{}},10002)
    write(runtime/'server-token',token,0,raw=True)
    write(runtime/'caller-token',token,10001,raw=True)
    write(runtime/'client.json',{'origin':'http://lab-analysis:8793','token_file':'/run/analysis/caller-token','workspace_root':'/app/data/tasks'},10001)
    # The uploader runs on the trusted host. Secrets are NOT container mounts.
    config=os.environ.pop('ARTEX_DRIVE_RCLONE_CONFIG','')
    recipient_text=os.environ.pop('ARTEX_SNAPSHOT_AGE_RECIPIENT','')
    match=re.search(r'\b(age1[0-9a-z]{20,})\b',recipient_text)
    if not config or not match:raise ValueError('explicit private uploader configuration required')
    recipient=match.group(1)
    uploader=runtime/'uploader';uploader.mkdir(mode=0o700);os.chown(uploader,10002,10002)
    write(uploader/'rclone.conf',config,10002,raw=True)
    write(uploader/'recipient',recipient,10002,raw=True)
    result=subprocess.run(['docker','compose','--profile','build-only','--profile','tailscale','-f',compose,
        'config','--format','json'],capture_output=True,timeout=30,check=True)
    value=json.loads(result.stdout)
    artex=value['services']['artex']
    artex.setdefault('environment',{}).update({'ARTEX_ANALYSIS_URL':'http://lab-analysis:8793',
        'ARTEX_ANALYSIS_TOKEN_FILE':'/run/analysis/server-token'})
    mounts=artex.setdefault('volumes',[])
    for source,target in (('server-token','server-token'),('caller-token','caller-token'),('client.json','client.json')):
        mounts.append({'type':'bind','source':str(runtime/source),'target':'/run/analysis/'+target,'read_only':True})
    networks=artex.setdefault('networks',{})
    if not isinstance(networks,dict):raise ValueError('resolved Compose networks required')
    networks['analysis-client']=None
    command=['--config','/run/analysis/controller.json','--state-dir','/state','--workspace','/workspace','--bind','0.0.0.0','--port','8793']
    if dynamic_profiles:
        write(runtime/'dynamic-policy.json',{'version':1,'source_sha':sha,'reviewed_source_sha':sha,
            'profiles':dynamic_profiles,'windows_host_risk_accepted':'windows-host' in dynamic_profiles,**({'operator_policy':'disposable-performance'} if performance else {})},10002)
        command+=['--dynamic-policy-file','/run/analysis/dynamic-policy.json']
    if enable_plans:command.append('--enable-plan-engine')
    if static_plan_tools:command.append('--enable-static-plan-tools')
    value['services']['lab-analysis']={'image':'artex-lab-analysis:session','user':'10002:10002',
        'read_only':True,'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],
        'pids_limit':64,'mem_limit':'384m','cpus':1,'restart':'no','init':True,
        'tmpfs':['/tmp:rw,noexec,nosuid,nodev,size=32m'],'command':command,
        'networks':{'analysis-client':None},
        'volumes':[{'type':'bind','source':str(runtime/'controller.json'),'target':'/run/analysis/controller.json','read_only':True},
                   {'type':'bind','source':str(state),'target':'/state'},
                   {'type':'bind','source':str(workspace),'target':'/workspace','read_only':True}]}
    if dynamic_profiles:
        value['services']['lab-analysis']['volumes'].append({'type':'bind','source':str(runtime/'dynamic-policy.json'),'target':'/run/analysis/dynamic-policy.json','read_only':True})
    value.setdefault('networks',{})['analysis-client']={'internal':True}
    if worker_gateway!='none':
        # No host ports and no public HTTP route. Private TCP Serve activation
        # and narrow tailnet ACLs remain separate reviewed operator decisions.
        value['networks']['analysis-worker-ingress']={'internal':True}
        ts_networks=value['services']['tailscale'].setdefault('networks',{})
        if not isinstance(ts_networks,dict):raise ValueError('resolved sidecar networks required')
        ts_networks['analysis-worker-ingress']=None
        value['services']['lab-worker-gateway']={'image':'artex-lab-analysis:session','user':'10003:10003',
            'entrypoint':['python','-I','-B','-c',"import sys; sys.path.insert(0, '/opt/lab'); import worker_gateway; worker_gateway.main()"],
            'command':['--mode',worker_gateway],'read_only':True,'cap_drop':['ALL'],
            'security_opt':['no-new-privileges:true'],'pids_limit':32,'mem_limit':'128m','cpus':0.5,
            'restart':'no','init':True,'tmpfs':['/tmp:rw,noexec,nosuid,nodev,size=8m'],
            'networks':{'analysis-client':None,'analysis-worker-ingress':None}}
    value['services']['tailscale']['environment']['TS_AUTHKEY']='${TS_AUTHKEY:-}'
    # Keep the deliberate HTTP-only hostname suffix selected at enrollment.
    # A resolved Compose literal otherwise defeats tailscale-up's environment.
    value['services']['tailscale']['environment']['TS_HOSTNAME']='${TS_HOSTNAME:-artex}'
    write(output,value,0)
    # Preserve ownership of the generated Compose file for the trusted runner,
    # while retaining mode 0600. Never hand this file to the agent.
    if os.environ.get('SUDO_UID'):os.chown(output,int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID']))
    write(runtime/'static-daemon.log','',10002,raw=True)
    write(runtime/'static-daemon.pid','',10002,raw=True)
    code=runtime/'host-code';code.mkdir(mode=0o755);code.chmod(0o755)
    for source in Path(__file__).parent.glob('*.py'):
        if source.name.startswith('test_') or source.name.endswith('_test.py'):continue
        destination=code/source.name;shutil.copyfile(source,destination);destination.chmod(0o644)
    return {'configured':True,'production_verified':False,'unknown_file_execution':False}


def main():
    parser=argparse.ArgumentParser()
    for name in ('runtime-dir','state-dir','workspace','base-compose','output'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--enable-plan-engine',action='store_true')
    parser.add_argument('--worker-gateway',choices=('none','static','fixture','both','dynamic','all'),default='none')
    parser.add_argument('--enable-static-plan-tools',action='store_true')
    parser.add_argument('--dynamic-mode',choices=('none','android','windows','both','android-network','network-both'),default='none')
    args=parser.parse_args();os.umask(0o077)
    prepare(args.runtime_dir,args.state_dir,args.workspace,args.base_compose,args.output,args.enable_plan_engine,args.worker_gateway,args.enable_static_plan_tools,args.dynamic_mode)
    print('Opt-in private analysis overlay written; no service started and no credentials printed')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Experimental analysis overlay rejected; activation not performed') from None
