#!/usr/bin/env python3
"""Actual Docker isolation test; harmless dummy credentials only. Linux host."""
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import uuid

IMAGE = 'artex-lab-control:test'


def command(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, timeout=120, **kwargs)


def main():
    if os.name != 'posix':
        raise SystemExit('Docker isolation validation requires Linux')
    session = str(uuid.uuid4())
    suffix = session[:8]
    network = 'artex-fixture-'+suffix
    broker_name, worker_name = 'artex-broker-'+suffix, 'artex-worker-'+suffix
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        for name in ('broker-state','worker-state'):
            (root/name).mkdir(mode=0o700)
        database=sqlite3.connect(root/'broker-state'/'broker.db')
        database.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, profile TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)')
        database.execute('INSERT INTO sessions VALUES (?,?,?,?)',(session,'android-preflight','dispatching',0))
        database.commit();database.close()
        for name in ('pat','caller','session'):
            (root/name).write_text('DUMMY_ONLY_'+secrets.token_hex(32))
            (root/name).chmod(0o600)
        (root/'policy.json').write_text(json.dumps({'repository':'fixture/not-a-real-lab', 'ref':'main','max_dispatches_per_hour':20}))
        (root/'policy.json').chmod(0o644)
        command('docker','run','--rm','--network','none','--user','0:0','--entrypoint','python',
                '-v',str(root)+':/init',IMAGE,'-c',
                'import os; from pathlib import Path; [os.chown(p,10002,10002) for p in [Path("/init"),*Path("/init").rglob("*")]]')
        environment = dict(os.environ, POSTGRES_PASSWORD='DUMMY_ONLY_TEST_PASSWORD',
            ARTEX_RUNNER_TOKEN='DUMMY_ONLY_TEST_RUNNER_TOKEN',
            ARTEX_HOST_WORKSPACE_ROOT=str(root/'tasks'),ARTEX_HOST_AUDIT_ROOT=str(root/'audit'),
            ARTEX_LAB_SECRET_DIR=str(root),ARTEX_LAB_CLIENT_CONFIG=str(Path('config/lab-client.example.json').resolve()),
            ARTEX_LAB_POLICY=str(root/'policy.json'),ARTEX_LAB_STATE_DIR=str(root/'broker-state'))
        command('docker','compose','-f','docker-compose.deploy.yml','-f','docker-compose.lab.yml','config','--quiet',env=environment)
        print('PASS: optional lab Compose overlay validates without publishing broker ports')
        hardening = ['--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                     '--pids-limit','64','--memory','128m','--cpus','0.5']
        created_network = False
        try:
            command('docker','network','create','--internal',network)
            created_network = True
            command('docker','run','-d','--name',broker_name,'--network',network,'--network-alias','fixture-broker',*hardening,
                    '-v',str(root/'pat')+':/run/secrets/pat:ro',
                    '-v',str(root/'caller')+':/run/caller-token:ro',
                    '-v',str(root/'policy.json')+':/run/policy.json:ro',
                    '-v',str(root/'broker-state')+':/state',IMAGE,
                    'broker.py','--policy','/run/policy.json','--pat-file','/run/secrets/pat',
                    '--caller-token-file','/run/caller-token','--state-dir','/state','--bind','0.0.0.0')
            command('docker','run','-d','--name',worker_name,'--network',network,'--network-alias','fixture-worker',*hardening,
                    '-v',str(root/'session')+':/run/session-token:ro',
                    '-v',str(root/'worker-state')+':/state',IMAGE,
                    'worker.py','--session-id',session,'--token-file','/run/session-token',
                    '--state-dir','/state','--bind','0.0.0.0')
            client = Path(__file__).with_name('container_client.py').read_bytes()
            result = command('docker','run','--rm','-i','--network',network,*hardening,
                             '-e','FIXTURE_SESSION_ID='+session,
                             '-v',str(root/'caller')+':/run/caller-token:ro',
                             '-v',str(root/'session')+':/run/session-token:ro',IMAGE,'-',input=client)
            print(result.stdout.decode().strip())
            command('docker','restart',broker_name,worker_name)
            resumed = command('docker','run','--rm','-i','--network',network,*hardening,
                             '-e','FIXTURE_SESSION_ID='+session,'-e','FIXTURE_EXPECT_RESUME=1',
                             '-v',str(root/'caller')+':/run/caller-token:ro',
                             '-v',str(root/'session')+':/run/session-token:ro',IMAGE,'-',input=client)
            print(resumed.stdout.decode().strip())
            print('PASS: real container restart retains fixture state and broker crash reconciliation')
            inspection = json.loads(command('docker','inspect',broker_name).stdout)[0]
            assert inspection['Config']['User'] == '10002:10002'
            assert inspection['HostConfig']['ReadonlyRootfs']
            assert not inspection['HostConfig']['Privileged']
            assert not inspection['HostConfig']['PortBindings']
            # Only coarse status is emitted. Do not print docker inspect or secret mounts.
            print('PASS: non-root, read-only, no public ports, no privilege, dedicated internal network')
        finally:
            for name in (broker_name,worker_name):
                subprocess.run(['docker','rm','-f',name],capture_output=True,check=False,timeout=30)
            if created_network:
                subprocess.run(['docker','network','rm',network],capture_output=True,check=False,timeout=30)
            # Restore host ownership so TemporaryDirectory cleanup works without sudo.
            command('docker','run','--rm','--network','none','--user','0:0','--entrypoint','python',
                    '-v',str(root)+':/init',IMAGE,'-c',
                    'import os; from pathlib import Path; [os.chown(p,'+str(os.getuid())+','+str(os.getgid())+') for p in [*Path("/init").rglob("*"),Path("/init")]]')


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as exc:
        # All credentials in this test are dummy. Only expose failure category, not raw output.
        print('::error title=Container fixture::Subprocess failed with exit code '+str(exc.returncode), file=sys.stderr)
        raise SystemExit('Container isolation fixture failed; raw diagnostics withheld') from None
    except Exception as exc:
        print('::error title=Container fixture::Failure category '+type(exc).__name__, file=sys.stderr)
        raise SystemExit('Container isolation fixture failed; raw diagnostics withheld') from None
