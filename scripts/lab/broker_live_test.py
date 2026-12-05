#!/usr/bin/env python3
"""Trusted GitHub host only. Real PAT stays in broker-only read-only mount.

Creates ephemeral containers and networks, dispatches only harmless probes,
then destroys local credentials. Never exports logs/inspect output or artifacts.
"""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from prepare_secrets import prepare

IMAGE = 'artex-lab-control:test'


def command(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True, timeout=120, **kwargs)


def main():
    pat = os.environ.pop('ARTEX_LAB_PAT', '')
    if os.geteuid() != 0:
        raise RuntimeError('trusted root bootstrap required')
    os.umask(0o077)
    suffix = secrets.token_hex(6)
    internal, egress = 'lab-caller-'+suffix, 'lab-egress-'+suffix
    broker_name = 'lab-live-broker-'+suffix
    caller_name = 'lab-live-caller-'+suffix
    created_networks = []
    with tempfile.TemporaryDirectory(prefix='artex-lab-live-') as directory:
        root = Path(directory)
        prepare(root/'secrets', root/'state', pat, agent_uid=10002)
        del pat
        (root/'policy.json').write_text(json.dumps({'repository':'sgpt1906-ui/Artex-Lab', 'ref':'main', 'max_dispatches_per_hour':4}))
        (root/'client.json').write_text(json.dumps({'broker_url':'http://lab-broker:8791', 'caller_token_file':'/run/lab/caller-token'}))
        for name in ('policy.json', 'client.json'):
            (root/name).chmod(0o444)
        hardening = ['--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true',
                     '--pids-limit','64','--memory','128m','--cpus','0.5']
        try:
            command('docker', 'network', 'create', '--internal', internal)
            created_networks.append(internal)
            command('docker', 'network', 'create', egress)
            created_networks.append(egress)
            command('docker','run','-d','--name',broker_name,'--network',internal,'--network-alias','lab-broker',*hardening,
                    '-v',str(root/'secrets/pat')+':/run/lab/pat:ro',
                    '-v',str(root/'secrets/caller-broker')+':/run/lab/caller-token:ro',
                    '-v',str(root/'policy.json')+':/run/lab/policy.json:ro',
                    '-v',str(root/'state')+':/state', IMAGE,
                    'broker.py','--policy','/run/lab/policy.json','--pat-file','/run/lab/pat',
                    '--caller-token-file','/run/lab/caller-token','--state-dir','/state','--bind','0.0.0.0')
            command('docker','network','connect',egress,broker_name)
            inspection = json.loads(command('docker','inspect',broker_name).stdout)[0]
            assert inspection['Config']['User'] == '10002:10002'
            assert not inspection['HostConfig']['PortBindings']
            assert inspection['HostConfig']['ReadonlyRootfs']
            assert not inspection['HostConfig']['Privileged']
            assert all(not value.startswith('ARTEX_LAB_PAT=') for value in inspection['Config']['Env'])
            client_source = Path(__file__).with_name('broker_live_client.py').read_bytes()
            # Caller has neither the broker state nor PAT mount nor egress network.
            result = subprocess.run(['docker','run','--rm','--name',caller_name,'-i','--network',internal,*hardening,
                    '-v',str(root/'secrets/caller-agent')+':/run/lab/caller-token:ro',
                    '-v',str(root/'client.json')+':/run/lab/client.json:ro',IMAGE,'-'],
                    input=client_source, check=True, capture_output=True, timeout=700)
            # Child prints only fixed assertions, profiles and numeric run IDs.
            print(result.stdout.decode(), end='')
        finally:
            subprocess.run(['docker','rm','-f',caller_name],capture_output=True,timeout=30)
            subprocess.run(['docker','rm','-f',broker_name],capture_output=True,timeout=30)
            for network in reversed(created_networks):
                subprocess.run(['docker','network','rm',network],capture_output=True,timeout=30)
    print('PASS: ephemeral broker credential files and networks removed')


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('Trusted broker integration test failed (details withheld); no automatic retry') from None
