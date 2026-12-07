#!/usr/bin/env python3
"""Real disposable ARTEX integration. No PAT; real LLM fixture is explicit opt-in."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from runtime_registration_test import command, application_port, APP_IMAGE, POSTGRES_IMAGE
from install_analysis_agent import install, KEY

APP_IMAGE=os.environ.get('ARTEX_TEST_APP_IMAGE',APP_IMAGE)
PHASE='startup'


def main():
    global PHASE
    if os.getuid()!=0: raise ValueError('trusted UID-separated fixture bootstrap required')
    os.umask(0o077)
    private=None
    if os.environ.get('ARTEX_PRIVATE_BROWSER_HOST')=='true':
        from private_browser_context import context,own_ip,PORT
        private=context();private['bind']=own_ip()+':'+str(PORT)+':8787'
    suffix=secrets.token_hex(6)
    network='analysis-runtime-'+suffix; front=network+'-front'
    pg=network+'-pg'; app=network+'-app'; controller=network+'-controller'
    with tempfile.TemporaryDirectory(prefix='artex-analysis-runtime-') as temporary:
        root=Path(temporary)
        token=secrets.token_urlsafe(48)
        for name in ('data','keys','state','workspace'): (root/name).mkdir(mode=0o700)
        os.chown(root/'state',10002,10002); os.chown(root/'workspace',10002,10002)
        (root/'workspace/fixture').write_bytes(b'HARMLESS ACTUAL ARTEX STATIC INGRESS')
        os.chown(root/'workspace/fixture',10002,10002)
        config=root/'controller.json'; config.write_text(json.dumps({'caller_token':token,'workers':{}})); os.chown(config,10002,10002)
        caller=root/'caller-token'; caller.write_text(token); os.chown(caller,10001,10001)
        client=root/'client.json'; client.write_text(json.dumps({'origin':'http://analysis-controller:8793','token_file':'/run/analysis/caller-token'})); os.chown(client,10001,10001)
        password=secrets.token_urlsafe(36)
        (root/'pg.env').write_text('POSTGRES_USER=artex\nPOSTGRES_DB=artex\nPOSTGRES_PASSWORD='+password+'\n')
        (root/'app.env').write_text('ARTEX_PG_HOST=fixture-pg\nARTEX_PG_PORT=5432\nARTEX_PG_USER=artex\nARTEX_PG_DBNAME=artex\nARTEX_PG_SSLMODE=disable\nARTEX_PG_PASSWORD='+password+'\nARTEX_JWT_KEY_DIR=/app/keys\nARTEX_SANDBOX=off\nARTEX_UPDATE_CHECK=0\nARTEX_ANALYSIS_URL=http://analysis-controller:8793\nARTEX_ANALYSIS_TOKEN_FILE=/run/analysis/caller-token\n')
        networks=[]
        try:
            PHASE='networks-and-database'
            command('docker','network','create','--internal',network); networks.append(network)
            command('docker','network','create',front); networks.append(front)
            command('docker','run','-d','--name',pg,'--network',network,'--network-alias','fixture-pg','--env-file',root/'pg.env',POSTGRES_IMAGE)
            for attempt in range(60):
                if subprocess.run(['docker','exec',pg,'pg_isready','-U','artex'],capture_output=True).returncode==0: break
                if attempt==59: raise ValueError('database readiness')
                time.sleep(1)
            PHASE='private-controller'
            command('docker','run','-d','--name',controller,'--network',network,'--network-alias','analysis-controller',
                    '--user','10002:10002','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                    '-v',str(root/'state')+':/state','-v',str(root/'workspace')+':/workspace:ro',
                    '-v',str(config)+':/run/controller.json:ro','artex-lab-analysis:test',
                    '--config','/run/controller.json','--state-dir','/state','--workspace','/workspace','--bind','0.0.0.0')
            PHASE='actual-application'
            command('docker','run','-d','--name',app,'--network',front,'--security-opt','no-new-privileges:true',
                    '--memory','2g','--cpus','2','--pids-limit','256','-p','127.0.0.1::8787','--env-file',root/'app.env',
                    *(['-p',private['bind']] if private else []),
                    '-v',str(root/'data')+':/app/data','-v',str(root/'keys')+':/app/keys',
                    '-v',str(caller)+':/run/analysis/caller-token:ro','-v',str(client)+':/run/analysis/client.json:ro',
                    '-v',str(Path(__file__).parent.resolve())+':/app/lab:ro',APP_IMAGE)
            command('docker','network','connect',network,app)
            info=json.loads(command('docker','inspect',app).stdout)[0]
            assert all('pat' not in mount['Destination'].lower() and 'docker.sock' not in mount['Destination'] for mount in info['Mounts'])
            PHASE='actual-auth'
            spec=importlib.util.spec_from_file_location('bootstrap',Path(__file__).parents[1]/'bootstrap-artex.py')
            bootstrap=importlib.util.module_from_spec(spec); spec.loader.exec_module(bootstrap)
            if private:
                bindings=info['NetworkSettings']['Ports']['8787/tcp']
                if len(bindings)!=2 or sum(row.get('HostIp')==private['bind'].split(':')[0] and row.get('HostPort')=='8799' for row in bindings)!=1:raise ValueError('exact private and loopback bindings required')
                info={**info,'NetworkSettings':{'Ports':{'8787/tcp':[row for row in bindings if row.get('HostIp')=='127.0.0.1']}}}
            bootstrap.BASE='http://127.0.0.1:'+application_port(info)
            bootstrap.wait_for_ready(); bootstrap.verify_unauthenticated_blocked()
            auth,fresh=bootstrap.ensure_auth(private['password'] if private else secrets.token_urlsafe(36),container_name=app); assert fresh
            PHASE='dedicated-agent-registration'
            first=install(bootstrap.request,auth); second=install(bootstrap.request,auth)
            assert first['created'] and not second['created']
            profile=bootstrap.request('GET','/api/agents/'+KEY,token=auth)[1]
            assert profile['agent']['interactive_shell'] is False
            PHASE='actual-executor-mcp'
            source='''import json,uuid
from analysis_mcp import AnalysisClient,handle
client=AnalysisClient('/run/analysis/client.json')
sample=client.call('analysis_import',{'relative_path':'fixture'})
response=handle({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'analysis_start','arguments':{'task_id':str(uuid.uuid4()),'profile':'static','sample_id':sample['sample_id']}}},client)
assert not response['result']['isError']
session=json.loads(response['result']['content'][0]['text'])
assert session['state']=='requested'
assert client.call('lab_subscribe',{'session_id':session['session_id'],'after':0})['events']
print('PASS: actual ARTEX executor private MCP import, static session and evidence events')
'''
            result=command('docker','exec','--user','10001:10001','--workdir','/app/lab','-i',app,'python3','-B','-',input=source.encode())
            print(result.stdout.decode().strip())
            if os.environ.get('ARTEX_BROWSER_FIXTURE')=='true':
                PHASE='seed-current-source-browser-evidence'
                seed="""import hashlib,io,json,struct,uuid,zlib
from evidence_store import EvidenceStore
store=EvidenceStore('/state/evidence')
sid=store.create(TASK,'static',session_id=SESSION)['session_id']
def put(kind,raw):
    return store.put_blob(sid,kind,io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
def chunk(kind,raw):
    return struct.pack('>I',len(raw))+kind+raw+struct.pack('>I',zlib.crc32(kind+raw)&0xffffffff)
png=b'\\x89PNG\\r\\n\\x1a\\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',2,2,8,2,0,0,0))+chunk(b'IDAT',zlib.compress((b'\\x00'+b'\\x20\\x80\\xc0'*2)*2))+chunk(b'IEND',b'')
put('screenshot',png)
put('log',b'OWNED_BROWSER_LOG: fixed generated observation, not executable behavior. <script>untrusted</script>')
file=put('file',b'OWNED_BROWSER_FILE: inert export bytes, never executed.')
print(json.dumps({'session_id':sid,'file_blob_id':file['blob_id'],'file_sha256':file['sha256']}))
store.db.close()
"""
                seed=seed.replace('TASK',repr(private['task_id']) if private else 'str(uuid.uuid4())').replace('SESSION',repr(private['session_id']) if private else 'None')
                evidence=json.loads(command('docker','exec','-i',controller,'python3','-B','-',input=seed.encode()).stdout)
                PHASE='current-source-browser'
                browser=command('docker','exec','--user','10001:10001','-i',app,'node',
                    '/app/lab/analysis_browser_fixture.cjs',input=json.dumps({'token':auth,'evidence':evidence}).encode(),timeout=180)
                print('::notice title=Current-source browser fixture::'+browser.stdout.decode().strip(),flush=True)
            if private:
                PHASE='independent-private-browser-peer'
                # The peer cancels only this generated evidence session after
                # all real browser/hash checks. Never a production session.
                deadline=time.monotonic()+600
                probe="from evidence_store import EvidenceStore;store=EvidenceStore('/state/evidence');print(store.session("+repr(private['session_id'])+")['state']);store.db.close()"
                while time.monotonic()<deadline:
                    result=command('docker','exec','-i',controller,'python3','-B','-',input=probe.encode()).stdout.strip()
                    if result==b'cancelled':break
                    time.sleep(3)
                else:raise ValueError('independent owned peer completion not observed')
                print('PASS: independent private HTTP browser peer acknowledged generated evidence session; not phone, HTTPS, submitted execution or independent ACL-boundary proof')
            if os.environ.get('ARTEX_LIVE_LLM_FIXTURE')=='true':
                PHASE='live-owned-evidence-model-tools-report'
                from live_llm_fixture import exercise
                exercise(bootstrap,auth,app,controller)
            print('PASS: actual ARTEX auth, dedicated no-shell analysis agent, MCP discovery, visibility and idempotent installation; registration checks alone do not prove LLM reasoning or sample execution')
        finally:
            for name in (app,controller,pg): subprocess.run(['docker','rm','-fv',name],capture_output=True,timeout=45)
            for name in reversed(networks): subprocess.run(['docker','network','rm',name],capture_output=True,timeout=30)

if __name__=='__main__':
    try: main()
    except Exception as exc:
        if PHASE=='current-source-browser':
            for line in getattr(exc,'stderr',b'').decode(errors='replace').splitlines():
                if line.startswith('::error title=Current-source browser fixture::'):print(line[:400],flush=True)
        if PHASE=='live-owned-evidence-model-tools-report':
            import live_llm_fixture
            PHASE+=':'+live_llm_fixture.PHASE
        print('::error title=Analysis runtime fixture::Fixed phase '+PHASE+' failed ('+type(exc).__name__+'); private details withheld')
        raise SystemExit(1) from None
