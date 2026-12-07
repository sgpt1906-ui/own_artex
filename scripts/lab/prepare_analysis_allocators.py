#!/usr/bin/env python3
"""Root-only materializer for independently enabled allocation services. BUILD ONLY.

Reads controller Actions secrets from the step environment, never prints them,
and writes only trusted-host-owned private files. Does not dispatch, join a
network, start a process or mount authority into any container.
"""
import argparse
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

from prepare_analysis_overlay import write
from prepare_allocated_worker import private_origin
from static_scheduler import IMAGE


from performance_policy import enabled as performance_enabled, master as performance_master

def prepare(runtime,mode,dynamic_mode='none'):
    performance=performance_enabled()
    if os.geteuid()!=0 or mode not in ('none','static','fixture','both'):raise ValueError('explicit trusted allocator bootstrap required')
    if dynamic_mode not in ('none','android','windows','both','android-network','network-both') or (mode=='none' and dynamic_mode=='none'):raise ValueError('at least one explicit allocation mode required')
    runtime=Path(runtime)
    if not runtime.is_absolute() or any(p.is_symlink() for p in (runtime,*runtime.parents)):raise ValueError('fixed private runtime required')
    info=runtime.stat()
    if info.st_uid!=0 or info.st_mode&0o022:raise ValueError('root-owned runtime required')
    sha=os.environ.get('GITHUB_SHA','');review=os.environ.get('ARTEX_WORKER_INGRESS_REVIEWED_SHA','')
    if not re.fullmatch('[0-9a-f]{40}',sha) or (not performance and (review!=sha or os.environ.get('ARTEX_WORKER_ACL_REVIEWED')!='true')):
        raise ValueError('exact reviewed source and separate ACL review required')
    repository=os.environ.get('GITHUB_REPOSITORY','');ref=os.environ.get('GITHUB_REF_NAME','')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}',ref) or '..' in ref:
        raise ValueError('fixed trusted workflow repository/ref required')
    origin=private_origin(os.environ.get('ARTEX_ALLOCATED_CONTROLLER_ORIGIN',''))
    parsed=urlsplit(origin)
    if parsed.scheme!='http' or parsed.port!=8793:raise ValueError('raw private TCP gateway requires encrypted-tailnet literal HTTP origin on port 8793')
    pat=os.environ.pop('ARTEX_LAB_PAT','');fixture=os.environ.pop('ARTEX_WORKER_DERIVATION_KEY','');static=os.environ.pop('ARTEX_STATIC_WORKER_DERIVATION_KEY','')
    if not pat or len(pat)>4096 or any(c.isspace() for c in pat):raise ValueError('selected repository Actions credential required')
    enabled=[]
    for name,key in (('fixture-allocator',fixture),('static-allocator',static)):
        if mode=='none':continue
        if (name=='fixture-allocator' and mode=='static') or (name=='static-allocator' and mode=='fixture'):continue
        if len(key)<48 or len(key)>4096 or any(c.isspace() for c in key) or key==pat:raise ValueError('independent profile-specific derivation master required')
        enabled.append((name,key))
    if len(enabled)==2 and fixture==static:raise ValueError('independent static and fixture masters required')
    image=os.environ.get('ARTEX_STATIC_TOOLBOX_IMAGE','')
    if mode in ('static','both') and not IMAGE.fullmatch(image):raise ValueError('reviewed immutable static toolbox image required')
    if any((runtime/name).exists() for name,_ in enabled):raise ValueError('fresh profile allocator configuration required')
    for name,key in enabled:
        root=runtime/name;root.mkdir(mode=0o700);os.chown(root,10002,10002)
        policy={'version':1,'enabled':True,'repository':repository,'ref':ref,'expected_sha':sha,'worker_ttl_seconds':21600}
        if name=='fixture-allocator':policy['profile']='android-fixture'
        else:policy['image_ref']=image
        write(root/'policy.json',policy,10002);write(root/'pat',pat,10002,raw=True);write(root/'master',key,10002,raw=True)
        write(runtime/(name+'.log'),'',10002,raw=True);write(runtime/(name+'.pid'),'',10002,raw=True)
    if dynamic_mode!='none':
        if not performance and os.environ.get('ARTEX_DYNAMIC_REVIEWED_SHA')!=sha:raise ValueError('exact reviewed dynamic source required')
        profiles=[];masters={}
        if dynamic_mode in ('android-network','network-both'):profiles.append(('android-network','ARTEX_ANDROID_WORKER_DERIVATION_KEY'))
        if dynamic_mode in ('android','both'):profiles.append(('android-offline','ARTEX_ANDROID_WORKER_DERIVATION_KEY'))
        if dynamic_mode in ('windows','both','network-both'):
            if not performance and os.environ.get('ARTEX_WINDOWS_HOST_RISK_ACCEPTED')!='true':raise ValueError('explicit direct Windows host risk acceptance required')
            profiles.append(('windows-host','ARTEX_WINDOWS_WORKER_DERIVATION_KEY'))
        seed=os.environ.pop('ARTEX_PERFORMANCE_BOOTSTRAP_SEED','')
        for profile,variable in profiles:
            key=performance_master(seed,profile,os.environ.get('GITHUB_RUN_ID',''),sha) if performance else os.environ.pop(variable,'')
            if not 48<=len(key)<=256 or any(c.isspace() for c in key) or key in (pat,fixture,static) or key in masters.values():
                raise ValueError('independent bounded dynamic worker master required')
            masters[profile]=key
        root=runtime/'dynamic-allocator';root.mkdir(mode=0o700);os.chown(root,10002,10002)
        write(root/'policy.json',{'version':1,'enabled':True,'repository':repository,'ref':ref,'expected_sha':sha,
            'profiles':list(masters),'worker_ttl_seconds':21600,**({'performance_parent_run_id':os.environ['GITHUB_RUN_ID']} if performance else {})},10002)
        write(root/'pat',pat,10002,raw=True)
        import json
        write(root/'master',json.dumps(masters,separators=(',',':')),10002,raw=True)
        write(runtime/'dynamic-allocator.log','',10002,raw=True);write(runtime/'dynamic-allocator.pid','',10002,raw=True)
    return len(enabled)+(1 if dynamic_mode!='none' else 0)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--runtime-dir',required=True)
    parser.add_argument('--mode',choices=('none','static','fixture','both'),default='none')
    parser.add_argument('--dynamic-mode',choices=('none','android','windows','both','android-network','network-both'),default='none')
    args=parser.parse_args();os.umask(0o077);prepare(args.runtime_dir,args.mode,args.dynamic_mode)
    print('Trusted allocator configurations written; no authority mounted, process started or workflow dispatched')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Trusted allocator bootstrap rejected; secret values withheld') from None
