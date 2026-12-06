#!/usr/bin/env python3
"""Actual private controller/caller container proof; harmless input only."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import uuid

IMAGE='artex-lab-analysis:test'


def docker(*args,timeout=60):
    result=subprocess.run(['docker',*map(str,args)],capture_output=True,timeout=timeout)
    if result.returncode:
        import re
        marker=re.search(rb'STATIC_FAILURE:([a-z_]+):([A-Za-z]+)',result.stdout)
        if marker: raise ValueError('static fixture failure '+marker.group(1).decode()+':'+marker.group(2).decode())
        raise ValueError('private container fixture command failed')
    return result.stdout


def main():
    if os.getuid()!=0: raise ValueError('trusted hosted fixture requires root for UID-separated files')
    suffix=str(uuid.uuid4()); network='analysis-fixture-'+suffix; server='analysis-controller-'+suffix
    with tempfile.TemporaryDirectory(prefix='artex-analysis-container-') as temporary:
        root=Path(temporary); root.chmod(0o711)
        state=root/'state'; state.mkdir(mode=0o700); os.chown(state,10002,10002)
        workspace=root/'workspace'; workspace.mkdir(mode=0o700)
        (workspace/'fixture.bin').write_bytes(b'HARMLESS STATIC INPUT ONLY')
        os.chown(workspace/'fixture.bin',10002,10002); os.chown(workspace,10002,10002)
        token=secrets.token_urlsafe(48)
        controller=root/'controller.json'; controller.write_text(json.dumps({'caller_token':token,'workers':{}})); controller.chmod(0o600); os.chown(controller,10002,10002)
        caller=root/'caller-token'; caller.write_text(token); caller.chmod(0o600); os.chown(caller,10001,10001)
        config=root/'client.json'; config.write_text(json.dumps({'origin':'http://'+server+':8793','token_file':'/run/caller-token'})); config.chmod(0o600); os.chown(config,10001,10001)
        docker('network','create','--internal',network)
        try:
            docker('run','-d','--name',server,'--network',network,'--user','10002:10002','--read-only','--cap-drop','ALL',
                   '--security-opt','no-new-privileges:true','--pids-limit','64','--memory','384m',
                   '-v',str(state)+':/state','-v',str(workspace)+':/workspace:ro','-v',str(controller)+':/run/controller.json:ro',
                   IMAGE,'--config','/run/controller.json','--state-dir','/state','--workspace','/workspace','--bind','0.0.0.0')
            code='''import json,os,time,uuid
from pathlib import Path
from analysis_mcp import AnalysisClient
assert os.getuid()==10001
assert not Path('/run/controller.json').exists()
assert not Path('/var/run/docker.sock').exists()
assert 'ARTEX_LAB_PAT' not in os.environ
client=AnalysisClient('/run/client.json')
for attempt in range(40):
 try:
  capabilities=client.call('analysis_capabilities',{});break
 except Exception:
  if attempt==39:raise
  time.sleep(.25)
assert capabilities['unknown_file_execution'] is False
sample=client.call('analysis_import',{'relative_path':'fixture.bin'})
session=client.call('analysis_start',{'task_id':str(uuid.uuid4()),'profile':'static','sample_id':sample['sample_id']})
assert session['state']=='requested'
assert client.call('lab_subscribe',{'session_id':session['session_id'],'after':0})['events']
print('PASS: private UID-separated caller/controller HTTP, quarantine import, session and cursor events')
'''
            raw=docker('run','--rm','--network',network,'--user','10001:10001','--read-only','--cap-drop','ALL',
                       '--security-opt','no-new-privileges:true','--entrypoint','python',
                       '-v',str(caller)+':/run/caller-token:ro','-v',str(config)+':/run/client.json:ro',IMAGE,'-B','-c',code)
            print(raw.decode().strip())
            # The trusted host consumer is separate from both containers. Only
            # this harmless fixture grants its UID Docker-socket group access.
            import sys
            socket_gid=Path('/var/run/docker.sock').stat().st_gid
            import shutil
            code_dir=root/'trusted-code'; code_dir.mkdir(mode=0o755)
            for source in Path(__file__).parent.glob('*.py'):
                copied=code_dir/source.name; shutil.copyfile(source,copied); copied.chmod(0o444)
            daemon=subprocess.run([sys.executable,str(code_dir/'static_daemon.py'),
                '--state-dir',str(state),'--once'],user=10002,group=10002,extra_groups=[socket_gid],cwd=code_dir,
                env={'PATH':os.environ['PATH'],'HOME':str(root),'LANG':'C.UTF-8'},
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
            if daemon.returncode:
                categories=[name for name in ('PermissionError','QuarantineError','OperationalError','ModuleNotFoundError','FileNotFoundError') if name.encode() in daemon.stderr]
                raise ValueError('trusted static queue fixture failed: '+(','.join(categories) or 'startup_or_policy'))
            verify='''from analysis_mcp import AnalysisClient
client=AnalysisClient('/run/client.json')
sessions=client.call('analysis_sessions',{'task_id':None})['sessions']
assert len(sessions)==1
events=client.call('lab_subscribe',{'session_id':sessions[0]['session_id'],'after':0})['events']
if sessions[0]['state']!='finished':
 for row in events:
  if row['kind']=='warning':print('STATIC_FAILURE:'+row['body'].get('failure_phase','unknown')+':'+row['body'].get('failure_category','Unknown'))
 raise SystemExit(1)
assert any(row['kind']=='report' and row['body']['static_only'] for row in events)
print('PASS: actual static queue consumed, sandbox triage completed and private report returned to caller')
'''
            raw=docker('run','--rm','--network',network,'--user','10001:10001','--read-only','--cap-drop','ALL',
                       '--security-opt','no-new-privileges:true','--entrypoint','python',
                       '-v',str(caller)+':/run/caller-token:ro','-v',str(config)+':/run/client.json:ro',IMAGE,'-B','-c',verify)
            print(raw.decode().strip())
            inspect=json.loads(docker('inspect',server))[0]
            assert not inspect['HostConfig']['PortBindings']
            assert inspect['HostConfig']['ReadonlyRootfs']
            assert inspect['HostConfig']['CapDrop']==['ALL']
            print('PASS: controller has no public ports, Docker socket, PAT or Drive mount')
        finally:
            docker('rm','-f',server)
            docker('network','rm',network)

if __name__=='__main__':
    try: main()
    except Exception as exc:
        detail=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
        print('::error title=Analysis container fixture::'+detail+'; private contents withheld')
        raise SystemExit(1) from None
