#!/usr/bin/env python3
"""Build harness for real private cross-runner harmless Android sessions.

Two trusted jobs derive independent ephemeral session/caller/worker identities
from an existing bootstrap secret without publishing them in Actions metadata.
The emulator worker never receives PAT/Drive credentials. No submitted samples.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import uuid

from evidence_store import EvidenceStore
from analysis_mcp import AnalysisClient
from provision_analysis import private_write

ROOT=Path(__file__).resolve().parents[2]
PHASE='bootstrap'


def identities():
    seed=os.environ.pop('LAB_BOOTSTRAP_SEED','')
    run=os.environ.get('GITHUB_RUN_ID','')+'-'+os.environ.get('GITHUB_RUN_ATTEMPT','')
    if len(seed)<20 or not os.environ.get('GITHUB_RUN_ID'): raise ValueError('trusted bootstrap context required')
    def derive(role): return hmac.new(seed.encode(),('artex-fixture-v1:'+run+':'+role).encode(),hashlib.sha256).hexdigest()
    sid=str(uuid.UUID(bytes=bytes.fromhex(derive('session'))[:16],version=4))
    task=str(uuid.UUID(bytes=bytes.fromhex(derive('task'))[:16],version=4))
    return sid,task,derive('caller'),derive('worker')


def host_ip():
    result=subprocess.run(['tailscale','ip','-4'],capture_output=True,check=True,timeout=15)
    import ipaddress
    value=result.stdout.decode().strip()
    if ipaddress.ip_address(value) not in ipaddress.ip_network('100.64.0.0/10'): raise ValueError('tailnet IPv4 required')
    return value


def worker_config(output):
    sid,_,_,worker=identities()
    status=json.loads(subprocess.run(['tailscale','status','--json'],capture_output=True,check=True,timeout=20).stdout)
    dns=status.get('Self',{}).get('DNSName','').rstrip('.')
    if '.' not in dns: raise ValueError('tailnet DNS required')
    suffix=dns.split('.',1)[1]
    host='artex-fc-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']+'.'+suffix
    # DNS maps only an expected run-scoped peer. Verify the resolved address is
    # in the tailnet range before provisioning an HTTP bearer origin.
    import ipaddress
    deadline=time.monotonic()+180
    address=None
    while time.monotonic()<deadline:
        try:
            candidate=socket.gethostbyname(host)
            if ipaddress.ip_address(candidate) in ipaddress.ip_network('100.64.0.0/10'):
                address=candidate; break
        except OSError: pass
        time.sleep(2)
    if not address: raise ValueError('private controller unavailable')
    private_write(output,{'origin':'http://'+address+':8793','session_id':sid,'token':worker})


def controller(directory):
    global PHASE
    sid,task,caller,worker=identities()
    directory=Path(directory).absolute(); directory.mkdir(mode=0o700,parents=True,exist_ok=False)
    state=directory/'state'; state.mkdir(mode=0o700)
    workspace=directory/'workspace'; workspace.mkdir(mode=0o700)
    store=EvidenceStore(state/'evidence')
    store.create(task,'android-fixture',session_id=sid)
    with store.db:
        store.db.execute('INSERT INTO worker_keys VALUES (?,?,?,0)',(sid,hashlib.sha256(worker.encode()).hexdigest(),int(time.time())+1800))
    store.db.close()
    private_write(directory/'controller.json',{'caller_token':caller,'workers':{}})
    token=directory/'caller-token'; token.write_text(caller); token.chmod(0o600)
    origin='http://'+host_ip()+':8793'
    private_write(directory/'client.json',{'origin':origin,'token_file':str(token)})
    env={'PATH':os.environ['PATH'],'LANG':'C.UTF-8','HOME':str(directory)}
    process=subprocess.Popen([sys.executable,str(ROOT/'scripts/lab/session_controller.py'),
        '--config',str(directory/'controller.json'),'--state-dir',str(state),'--workspace',str(workspace),'--bind',host_ip()],
        env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        PHASE='controller-start'
        client=AnalysisClient(directory/'client.json')
        deadline=time.monotonic()+30
        while True:
            try: client.call('analysis_capabilities',{}); break
            except Exception:
                if time.monotonic()>deadline: raise ValueError('controller did not start')
                time.sleep(.25)
        counters=[]
        actions=('prepare','launch','observe','advance','observe','screen','logs','stop')
        PHASE='atomic-fixture-macro'
        macro=client.call('lab_batch',{'session_id':sid,'batch_id':str(uuid.uuid4()),'steps':['fixture.'+action for action in actions]})
        if len(macro.get('operation_ids',[]))!=len(actions): raise ValueError('incomplete macro acceptance')
        for action,identity in zip(actions,macro['operation_ids']):
            PHASE='fixture-'+action
            deadline=time.monotonic()+900
            while True:
                operation=client.call('lab_operation',{'session_id':sid,'operation_id':identity})
                if operation['state']=='succeeded': break
                if operation['state'] in ('failed','ambiguous') or time.monotonic()>deadline:
                    raise ValueError('fixture operation did not succeed')
                time.sleep(1)
            if action=='observe': counters.append(operation['result']['observation']['counter_labels'])
        if counters!=[['Counter: 0'],['Counter: 1']]: raise ValueError('fixture UI transition not observed')
        waited=client.call('lab_wait',{'session_id':sid,'operation_id':macro['operation_ids'][-1],'seconds':1})
        if not waited['reached_terminal']: raise ValueError('terminal wait not observed')
        events=client.call('lab_subscribe',{'session_id':sid,'after':0})['events']
        if not any(row['kind']=='evidence.created' and row['body']['kind']=='screenshot' for row in events):
            raise ValueError('missing private screenshot evidence')
        session=client.call('lab_status',{'session_id':sid})
        if session['state']!='finished': raise ValueError('fixture session not finished')
        print('PASS: private cross-runner atomic fixture macro, terminal wait, cursor events and evidence collection; no unknown-file execution')
        return state
    finally:
        process.terminate()
        try: process.wait(timeout=10)
        except subprocess.TimeoutExpired: process.kill(); process.wait()


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('mode',choices=['controller','worker-config'])
    parser.add_argument('--path',required=True); args=parser.parse_args(); os.umask(0o077)
    if args.mode=='controller': controller(args.path)
    else: worker_config(args.path)

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('::error title=Private cross-runner fixture::Fixed phase '+PHASE+' failed ('+type(exc).__name__+'); details withheld')
        raise SystemExit(1) from None
