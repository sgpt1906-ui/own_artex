#!/usr/bin/env python3
"""Real allocation/gateway/sample/action/evidence proof using only owned bytes.

Runs on a trusted disposable controller allocation. The scheduler gets PAT and
profile masters; workers receive neither. No production state or Drive restore.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import uuid

from analysis_mcp import AnalysisClient
from dynamic_scheduler import DynamicAllocator
from evidence_store import EvidenceStore
from performance_policy import master
from broker import GitHub
from runtime_registration_test import command
from static_daemon import process_one
from android_fixture_test import build

PHASE='owned-build'
def main():
    global PHASE
    if os.getuid()==0:raise ValueError('ordinary hosted controller user required')
    sha=os.environ['GITHUB_SHA'];run=os.environ['GITHUB_RUN_ID']
    seed=os.environ.pop('ARTEX_PERFORMANCE_BOOTSTRAP_SEED','')
    pat=os.environ.pop('ARTEX_LAB_PAT','')
    if not pat:raise ValueError('existing Actions dispatch credential required')
    profiles=('windows-host','android-network')
    masters={profile:master(seed,profile,run,sha) for profile in profiles};del seed
    private_ip=command('tailscale','ip','-4').stdout.decode().strip()
    import ipaddress
    if ipaddress.ip_address(private_ip) not in ipaddress.ip_network('100.64.0.0/10'):raise ValueError('private hosted node required')
    suffix=secrets.token_hex(6);network='perf-e2e-'+suffix;controller=network+'-c';gateway=network+'-g'
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='artex-performance-owned-') as temporary:
        root=Path(temporary);state=root/'state';state.mkdir();workspace=root/'workspace';workspace.mkdir()
        command('x86_64-w64-mingw32-gcc',str(Path(__file__).with_name('fixtures')/'windows_performance_fixture.c'),'-O2','-s','-o',str(workspace/'fixture.exe'),'-luser32')
        apk=build(Path(__file__).with_name('fixtures')/'android-network').resolve()
        (workspace/'fixture.apk').write_bytes(apk.read_bytes())
        caller=secrets.token_urlsafe(48)
        def private(path,value):path.write_text(json.dumps(value));path.chmod(0o600)
        private(root/'controller.json',{'caller_token':caller,'workers':{}})
        private(root/'policy.json',{'version':1,'source_sha':sha,'reviewed_source_sha':sha,'profiles':list(profiles),'windows_host_risk_accepted':True})
        process_names=[];allocator=None;store=None
        try:
            PHASE='actual-controller-gateway'
            command('docker','network','create',network)
            command('docker','run','-d','--name',controller,'--network',network,'--network-alias','lab-analysis',
                '--user',str(os.getuid())+':'+str(os.getgid()),'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                '-p','127.0.0.1::8793','-v',str(state)+':/state','-v',str(workspace)+':/workspace:ro',
                '-v',str(root/'controller.json')+':/run/controller.json:ro','-v',str(root/'policy.json')+':/run/policy.json:ro',
                'artex-lab-analysis:test','--config','/run/controller.json','--state-dir','/state','--workspace','/workspace',
                '--bind','0.0.0.0','--dynamic-policy-file','/run/policy.json','--enable-plan-engine')
            process_names.append(controller)
            command('docker','run','-d','--name',gateway,'--network',network,
                '--user',str(os.getuid())+':'+str(os.getgid()),'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                '-p',private_ip+':8793:8793','--entrypoint','python3','artex-lab-analysis:test',
                '-I','-B','-c',"import sys;sys.path.insert(0,'/opt/lab');from worker_gateway import main;main()",'--mode','dynamic')
            process_names.append(gateway)
            PHASE='inspect-controller-bindings'
            info=json.loads(command('docker','inspect',controller).stdout)[0]
            if info.get('State',{}).get('Running') is not True:
                raw=command('docker','logs',controller).stderr.decode(errors='ignore').lower()
                print('::notice title=Owned controller startup diagnosis::'+json.dumps({key:marker in raw for key,marker in {'permission_error':'permission denied','policy_error':'dynamic policy','sqlite_error':'sqlite','import_error':'modulenotfounderror'}.items()},sort_keys=True))
                raise ValueError('owned controller did not remain running')
            bindings=info.get('NetworkSettings',{}).get('Ports',{}).get('8793/tcp') or []
            if len(bindings)!=1 or bindings[0]['HostIp']!='127.0.0.1':raise ValueError('private caller binding required')
            origin='http://127.0.0.1:'+bindings[0]['HostPort']
            token=root/'caller';token.write_text(caller);token.chmod(0o600)
            private(root/'client.json',{'origin':origin,'token_file':str(token)})
            client=AnalysisClient(root/'client.json')
            for index in range(60):
                try:client.call('analysis_capabilities',{});break
                except Exception:
                    if index==59:raise
                    time.sleep(1)
            PHASE='real-plans-and-dispatch'
            plans={}
            for profile,name in (('windows-host','fixture.exe'),('android-network','fixture.apk')):
                sample=client.call('analysis_import',{'relative_path':name})
                plan=client.call('analysis_plan_create',{'plan_id':str(uuid.uuid4()),'profile':profile,'sample_id':sample['sample_id']})
                plans[profile]=plan
            store=EvidenceStore(state/'evidence')
            policy={'version':1,'enabled':True,'repository':os.environ['GITHUB_REPOSITORY'],'ref':os.environ['GITHUB_REF_NAME'],
                'expected_sha':sha,'profiles':list(profiles),'worker_ttl_seconds':3600,'performance_parent_run_id':run}
            allocator=DynamicAllocator(store,GitHub(policy['repository'],policy['ref'],pat),masters,policy);del pat,masters
            deadline=time.monotonic()+1500;last_inventory=0
            while time.monotonic()<deadline:
                process_one(state)
                if time.monotonic()-last_inventory>=15:allocator.tick();last_inventory=time.monotonic()
                current={profile:client.call('analysis_plan_status',{'plan_id':plan['plan_id']}) for profile,plan in plans.items()}
                # Let both independent profiles reach a terminal outcome so an
                # early Windows failure cannot erase the Android boot proof.
                if all(plan['state'] in ('finished','failed','lost','cancelled','blocked') for plan in current.values()) and any(plan['state']!='finished' for plan in current.values()):
                    for profile,plan in current.items():
                        operations=store.db.execute('SELECT method,state FROM operations WHERE session=?',(plan['session_id'],)).fetchall()
                        print('::notice title=Owned performance plan diagnosis::'+json.dumps({'profile':profile,'plan_state':plan['state'],'operations':[{'method':method,'state':state} for method,state in operations]},sort_keys=True))
                    for profile,plan in current.items():
                        baseline=store.db.execute('SELECT static_plan FROM plan_dynamic_baseline WHERE plan=?',(plan['plan_id'],)).fetchone()
                        if baseline and baseline[0]:
                            linked=store.db.execute('SELECT session FROM analysis_plans WHERE id=?',(baseline[0],)).fetchone()
                            if linked:
                                for event in store.events(linked[0])['events']:
                                    if event['kind']=='warning':
                                        body=event['body']
                                        print('::notice title=Owned static prerequisite diagnosis::'+json.dumps({'profile':profile,'phase':body.get('failure_phase'),'category':body.get('failure_category')},sort_keys=True))
                        allocation=store.db.execute('SELECT state FROM dynamic_allocations WHERE session=?',(plan['session_id'],)).fetchone()
                        print('::notice title=Owned allocation diagnosis::'+json.dumps({'profile':profile,'allocation_state':allocation[0] if allocation else 'not_reserved'},sort_keys=True))
                    raise ValueError('owned remote plan did not complete')
                if all(plan['state']=='finished' for plan in current.values()):break
                time.sleep(2)
            else:raise ValueError('owned remote allocation deadline exceeded')
            PHASE='verify-actual-evidence-and-network'
            for profile,plan in current.items():
                sid=plan['session_id']
                rows=store.db.execute('SELECT method,state FROM operations WHERE session=?',(sid,)).fetchall()
                if not rows or any(state!='succeeded' for _,state in rows):raise ValueError('actual actions incomplete')
                artifacts=store.artifact_catalog(sid)['artifacts'];kinds={row['kind'] for row in artifacts}
                if not {'screenshot','log','report'}.issubset(kinds):raise ValueError('actual remote evidence missing')
                if profile=='windows-host' and 'file' not in kinds:raise ValueError('actual Windows file export missing')
                network_seen=False
                for row in artifacts:
                    metadata,path=store.blob(sid,row['blob_id']);raw=path.read_bytes()
                    if hashlib.sha256(raw).hexdigest()!=metadata['sha256']:raise ValueError('actual remote evidence hash mismatch')
                    if row['kind']=='screenshot' and not raw.startswith(b'\x89PNG\r\n\x1a\n'):raise ValueError('actual remote PNG missing')
                    if row['kind']=='log' and b'NETWORK_FIXTURE_OK status=200' in raw:network_seen=True
                if profile=='android-network' and not network_seen:raise ValueError('owned APK HTTPS success not recorded')
                print('::notice title=Owned performance E2E::'+json.dumps({'profile':profile,'real_dispatch':True,'real_worker_gateway':True,
                    'real_sample_transfer':True,'all_actions_succeeded':True,'evidence_hashes_verified':True,
                    'owned_apk_https_200':network_seen if profile=='android-network' else None,'isolation_required':False,
                    'scope':'repository-owned bytes only, not arbitrary-sample outcome guarantee'},sort_keys=True))
        finally:
            # Cancel only verified child allocations belonging to this proof.
            # Do this before removing the controller, including failed proofs.
            if allocator is not None and store is not None:
                for sid,profile in store.db.execute('SELECT session,profile FROM dynamic_allocations').fetchall():
                    try:
                        current=store.session(sid)
                        if current['state'] not in ('finished','failed','lost','cancelled'):
                            store.transition(sid,'cancelled',current['revision'])
                        allocator.reconcile(sid,allocator.runs(profile))
                    except Exception:
                        print('::warning title=Owned child cleanup::Verified cancellation unresolved; inspect child workflow state, no redispatch')
                store.db.close()
            for name in reversed(process_names):subprocess.run(['docker','rm','-fv',name],capture_output=True,timeout=45)
            subprocess.run(['docker','network','rm',network],capture_output=True,timeout=30)

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('::error title=Owned performance E2E::phase='+PHASE+' failed ('+type(exc).__name__+'); private details withheld',flush=True)
        raise SystemExit(1)
