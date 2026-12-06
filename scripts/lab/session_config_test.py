#!/usr/bin/env python3
"""Actual Docker Compose resolution of opt-in session, dummy keys only."""
import json
import os
from pathlib import Path
import shutil
import tempfile

import prepare_session


def main():
    if os.geteuid() != 0:
        raise RuntimeError('trusted root required for fixture ownership')
    source = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(prefix='artex-compose-fixture-') as directory:
        root = Path(directory)
        for name in ('docker-compose.deploy.yml','docker-compose.lab.yml'):
            shutil.copyfile(source/name,root/name)
        (root/'.env').write_text('POSTGRES_PASSWORD=DUMMY_ONLY_TEST_PASSWORD\nARTEX_RUNNER_TOKEN=DUMMY_ONLY_RUNNER_TOKEN\n'
                                 'ARTEX_HOST_WORKSPACE_ROOT='+str(root/'tasks')+'\nARTEX_HOST_AUDIT_ROOT='+str(root/'audit')+'\n')
        original = prepare_session.ROOT
        prepare_session.ROOT = root
        try:
            output = root/'compose.json'
            token = 'DUMMY_ONLY_'+'x'*48
            prepare_session.prepare_session(root/'runtime',output,token)
            data = json.loads(output.read_text())
            assert token not in output.read_text()
            assert data['networks']['lab-control']['internal']
            assert 'tailscale' in data['services'] and 'artex-worker' in data['services']
            assert data['services']['tailscale']['environment']['TS_AUTHKEY'] == '${TS_AUTHKEY:-}'
            # Re-read the generated file with a later, dummy UI bootstrap key.
            # Real keys must not be frozen into the rendered file.
            import subprocess
            check = subprocess.run(['docker','compose','--profile','tailscale','-f',str(output),
                                     'config','--format','json'],cwd=root,
                                   env=dict(os.environ,TS_AUTHKEY='DUMMY_LATE_BOUND_KEY'),
                                   capture_output=True,check=True,timeout=30)
            resolved = json.loads(check.stdout)
            assert resolved['services']['tailscale']['environment']['TS_AUTHKEY'] == 'DUMMY_LATE_BOUND_KEY'
            assert 'DUMMY_LATE_BOUND_KEY' not in output.read_text()
            broker, app = data['services']['lab-broker'], data['services']['artex']
            assert not broker.get('ports')
            assert broker['read_only'] and broker['user'] == '10002:10002'
            assert 'ARTEX_LAB_PAT' not in broker.get('environment',{})
            assert 'ARTEX_LAB_PAT' not in app.get('environment',{})
            assert any(v['target'] == '/run/lab/pat' and v['read_only'] for v in broker['volumes'])
            assert not any(v['target'] in ('/run/lab/pat','/state') for v in app['volumes'])
            assert any(v['target'] == '/run/lab/caller-token' and v['read_only'] for v in app['volumes'])
            assert (root/'.lab-runtime-state').stat().st_uid == 10002
            assert output.stat().st_mode & 0o777 == 0o600
        finally:
            prepare_session.ROOT = original
    print('PASS: resolved opt-in session Compose separates broker PAT/state from caller-only application')


if __name__ == '__main__':
    try: main()
    except Exception:
        raise SystemExit('Session Compose fixture failed; private details withheld') from None
