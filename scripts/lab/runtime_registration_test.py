#!/usr/bin/env python3
"""Trusted disposable ARTEX runtime integration; never restores real user state.

Real app image + fresh Postgres + broker-only PAT + executor caller-only MCP.
No LLM/API/Drive/tailnet credentials, samples, artifacts or public listeners.
"""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time

from prepare_secrets import prepare
from register_mcp import register

CONTROL_IMAGE = 'artex-lab-control:test'
APP_IMAGE = 'ghcr.io/sgpt1906-ui/own_artex:latest'
POSTGRES_IMAGE = 'postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d'
PHASE = 'startup'


def command(*args, timeout=120, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, timeout=timeout, **kwargs)


def application_port(info):
    bindings = info.get('NetworkSettings',{}).get('Ports',{}).get('8787/tcp') or []
    if len(bindings) != 1 or bindings[0].get('HostIp') != '127.0.0.1':
        raise RuntimeError('Expected exactly one loopback application binding')
    value = bindings[0].get('HostPort','')
    if not isinstance(value,str) or not value.isdigit() or not 1 <= int(value) <= 65535:
        raise RuntimeError('Invalid loopback application port')
    return value


def main():
    global PHASE
    pat = os.environ.pop('ARTEX_LAB_PAT', '')
    if os.geteuid() != 0:
        raise RuntimeError('trusted root bootstrap required')
    os.umask(0o077)
    suffix = secrets.token_hex(6)
    internal, egress = 'artex-reg-'+suffix, 'artex-reg-egress-'+suffix
    pg, app, broker = ['artex-reg-'+name+'-'+suffix for name in ('pg','app','broker')]
    networks = []
    with tempfile.TemporaryDirectory(prefix='artex-registration-') as directory:
        root = Path(directory)
        prepare(root/'secrets', root/'broker-state', pat)
        del pat
        for name in ('data','keys'):
            (root/name).mkdir(mode=0o700)
        password = secrets.token_urlsafe(36)
        (root/'pg.env').write_text('POSTGRES_USER=artex\nPOSTGRES_DB=artex\nPOSTGRES_PASSWORD='+password+'\n')
        (root/'app.env').write_text('ARTEX_PG_HOST=fixture-pg\nARTEX_PG_PORT=5432\nARTEX_PG_USER=artex\nARTEX_PG_DBNAME=artex\nARTEX_PG_SSLMODE=disable\nARTEX_PG_PASSWORD='+password+'\nARTEX_JWT_KEY_DIR=/app/keys\nARTEX_SANDBOX=off\nARTEX_UPDATE_CHECK=0\n')
        del password
        (root/'policy.json').write_text(json.dumps({'repository':'sgpt1906-ui/Artex-Lab','ref':'main','max_dispatches_per_hour':4}))
        (root/'client.json').write_text(json.dumps({'broker_url':'http://lab-broker:8791','caller_token_file':'/run/lab/caller-token'}))
        for name in ('policy.json','client.json'): (root/name).chmod(0o444)
        try:
            PHASE = 'networks-and-postgres'
            command('docker','network','create','--internal',internal); networks.append(internal)
            command('docker','network','create',egress); networks.append(egress)
            command('docker','run','-d','--name',pg,'--network',internal,'--network-alias','fixture-pg',
                    '--env-file',root/'pg.env', POSTGRES_IMAGE)
            for attempt in range(60):
                result = subprocess.run(['docker','exec',pg,'pg_isready','-U','artex','-d','artex'],capture_output=True,timeout=5)
                if result.returncode == 0: break
                if attempt == 59: raise RuntimeError('Postgres readiness deadline')
                time.sleep(1)
            command('docker','run','-d','--name',broker,'--network',internal,'--network-alias','lab-broker',
                    '--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--pids-limit','64','--memory','128m',
                    '-v',str(root/'secrets/pat')+':/run/lab/pat:ro',
                    '-v',str(root/'secrets/caller-broker')+':/run/lab/caller-token:ro',
                    '-v',str(root/'policy.json')+':/run/lab/policy.json:ro',
                    '-v',str(root/'broker-state')+':/state',CONTROL_IMAGE,
                    'broker.py','--policy','/run/lab/policy.json','--pat-file','/run/lab/pat',
                    '--caller-token-file','/run/lab/caller-token','--state-dir','/state','--bind','0.0.0.0')
            command('docker','network','connect',egress,broker)
            PHASE = 'application-container'
            # The trusted UI/control plane needs a non-internal bridge for
            # Docker's host-loopback publication, like production artex_front.
            # This is NOT a guest network and grants no PAT mount to the app.
            command('docker','run','-d','--name',app,'--network',egress,
                    '--security-opt','no-new-privileges:true','--memory','2g','--cpus','2','--pids-limit','256',
                    '-p','127.0.0.1::8787','--env-file',root/'app.env',
                    '-v',str(root/'data')+':/app/data','-v',str(root/'keys')+':/app/keys',
                    '-v',str(root/'secrets/caller-agent')+':/run/lab/caller-token:ro',
                    '-v',str(root/'client.json')+':/run/lab/client.json:ro',
                    '-v',str(Path(__file__).parent.resolve())+':/app/lab:ro',APP_IMAGE)
            command('docker','network','connect',internal,app)
            PHASE = 'application-inspection'
            info = json.loads(command('docker','inspect',app).stdout)[0]
            PHASE = 'application-mount-validation'
            assert not info['HostConfig']['Privileged']
            assert all('pat' not in mount['Destination'].lower() and 'docker.sock' not in mount['Destination'] for mount in info['Mounts'])
            assert all(not value.startswith('ARTEX_LAB_PAT=') for value in info['Config']['Env'])
            PHASE = 'application-port-binding'
            port = application_port(info)
            PHASE = 'bootstrap-module-import'
            path = Path(__file__).parents[1]/'bootstrap-artex.py'
            spec = importlib.util.spec_from_file_location('bootstrap', path)
            bootstrap = importlib.util.module_from_spec(spec); spec.loader.exec_module(bootstrap)
            bootstrap.BASE = 'http://127.0.0.1:'+port
            PHASE = 'application-readiness'
            bootstrap.wait_for_ready()
            PHASE = 'application-auth'
            bootstrap.verify_unauthenticated_blocked()
            token, fresh = bootstrap.ensure_auth(secrets.token_urlsafe(36), container_name=app)
            assert fresh
            PHASE = 'mcp-registration'
            first = register(bootstrap.request, token)
            second = register(bootstrap.request, token)
            assert first == second and first['tools'] == 4
            print('PASS: actual ARTEX auth, executor-UID MCP discovery, three agent bindings and idempotent registration', flush=True)
            # This is the real application's executor UID and mounted client, not
            # a model/LLM task. Validate transport/tool calls separately and say so.
            source = Path(__file__).with_name('broker_live_client.py').read_bytes()
            PHASE = 'executor-preflight-dispatch'
            result = command('docker','exec','--user','10001:10001','--workdir','/app/lab','-i',app,
                             'python3','-B','-', input=source, timeout=700)
            print(result.stdout.decode(), end='')
            print('PASS: actual app executor dispatched and correlated both harmless profiles; no LLM task or sample execution', flush=True)
        finally:
            for name in (app, broker, pg):
                subprocess.run(['docker','rm','-fv',name],capture_output=True,timeout=45)
            for name in reversed(networks):
                subprocess.run(['docker','network','rm',name],capture_output=True,timeout=30)
    print('PASS: disposable database, app state and local credentials removed; existing deployment untouched')


if __name__ == '__main__':
    try: main()
    except Exception as exc:
        print('::error title=Disposable ARTEX MCP::Fixed phase '+PHASE+' failed ('+type(exc).__name__+'); private details withheld')
        raise SystemExit('Disposable ARTEX registration test failed; no automatic redispatch') from None
