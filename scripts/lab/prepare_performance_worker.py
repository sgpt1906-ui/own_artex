#!/usr/bin/env python3
"""Trusted pre-ingress enrollment for explicitly accepted disposable hosts.

Uses the existing tailnet bootstrap only before any payload download. No new
secret/variable administration is required. Session material stays scoped and
there is deliberately no claim of independent tag/ACL or malware isolation.
"""
import argparse
import json
import os
import subprocess
import time

from performance_policy import enabled,master,boundary,controller_origin,verify_parent
from broker import GitHub
from prepare_dynamic_worker import prepare


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--directory',required=True);parser.add_argument('--session-id',required=True)
    parser.add_argument('--profile',choices=('android-offline','android-network','windows-host'),required=True)
    parser.add_argument('--controller-run-id',required=True)
    parser.add_argument('--expected-sha',required=True)
    args=parser.parse_args()
    token=os.environ.pop('ARTEX_PARENT_READ_TOKEN','')
    import re
    if not re.fullmatch(r'[1-9][0-9]{0,19}',args.controller_run_id) or not re.fullmatch('[0-9a-f]{40}',args.expected_sha):raise ValueError('exact parent/source identity required')
    repository=os.environ.get('GITHUB_REPOSITORY','')
    status,parent=GitHub(repository,'',token)._request('GET','/actions/runs/'+args.controller_run_id)
    if status!=200:raise ValueError('parent read required')
    verify_parent(parent,args.controller_run_id,repository,args.expected_sha)
    os.environ['ARTEX_VERIFIED_OWNER_PARENT']='true'
    # This scoped bootstrap prepares authority for the parent's immutable source,
    # not whichever commit the dispatch branch happens to point at now. The job
    # checks out exactly this verified SHA before running any payload worker.
    os.environ['GITHUB_SHA']=args.expected_sha
    del token
    if not enabled():raise ValueError('explicit disposable-host acceptance required')
    seed=os.environ.pop('ARTEX_PERFORMANCE_BOOTSTRAP_SEED','')
    derived=master(seed,args.profile,args.controller_run_id,os.environ['GITHUB_SHA']);del seed
    status=json.loads(subprocess.run(['tailscale','status','--json'],capture_output=True,check=True,timeout=20).stdout)
    origin=None;deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        try:origin=controller_origin(args.controller_run_id,status);break
        except (OSError,ValueError):time.sleep(2)
    if not origin:raise ValueError('run-scoped private controller unavailable')
    os.environ['ARTEX_DYNAMIC_WORKER_MASTER']=derived;del derived
    os.environ['ARTEX_ALLOCATED_CONTROLLER_ORIGIN']=origin
    os.environ['ARTEX_DYNAMIC_BOUNDARY_REVIEW']=boundary(os.environ['GITHUB_SHA'])
    prepare(args.directory,args.session_id,args.profile)
    print('Performance-host worker enrolled with session-only authority; no isolation claim or infrastructure secret retained')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Disposable-host enrollment rejected before payload ingress; private details withheld') from None
