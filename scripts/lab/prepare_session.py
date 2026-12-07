#!/usr/bin/env python3
"""Trusted host-only, fail-closed opt-in broker Compose configuration.

PAT never enters compose env/config. Only absolute secret-file mounts enter it.
The private SQLite ledger is outside all application mounts and checkpointed by
snapshot_manager through ledger.py. Does not start or restart any service.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess

from prepare_secrets import check_path, prepare

ROOT = Path(__file__).resolve().parents[2]


def prepare_session(runtime, output, pat):
    runtime, output = check_path(runtime), check_path(output)
    if runtime.exists() or output.exists():
        raise ValueError('fresh runtime and compose paths required')
    runtime.mkdir(mode=0o700)
    prepare(runtime/'secrets', ROOT/'.lab-runtime-state', pat)
    policy = runtime/'policy.json'
    policy.write_text(json.dumps({'repository':'sgpt1906-ui/Artex-Lab', 'ref':'main', 'max_dispatches_per_hour':20}))
    client = runtime/'client.json'
    client.write_text(json.dumps({'broker_url':'http://lab-broker:8791','caller_token_file':'/run/lab/caller-token'}))
    for path in (policy,client): path.chmod(0o444)
    env = dict(os.environ, ARTEX_LAB_SECRET_DIR=str(runtime/'secrets'),
               ARTEX_LAB_STATE_DIR=str(ROOT/'.lab-runtime-state'), ARTEX_LAB_POLICY=str(policy),
               ARTEX_LAB_CLIENT_CONFIG=str(client))
    env.pop('ARTEX_LAB_PAT', None)
    result = subprocess.run(['docker','compose','--profile','build-only','--profile','tailscale',
                             '-f','docker-compose.deploy.yml','-f','docker-compose.lab.yml',
                             'config','--format','json'],cwd=ROOT,env=env,capture_output=True,check=True,timeout=30)
    value = json.loads(result.stdout)
    if value['services']['lab-broker'].get('ports'):
        raise ValueError('broker public ports forbidden')
    # The UI sidecar is started in a LATER step, after OAuth has minted its
    # single-use key. Do not freeze its absent key during config resolution.
    # Preserve the placeholder, not a credential, for Compose's later read.
    value['services']['tailscale']['environment']['TS_AUTHKEY'] = '${TS_AUTHKEY:-}'
    value['services']['tailscale']['environment']['TS_HOSTNAME'] = '${TS_HOSTNAME:-artex}'
    fd = os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600)
    with os.fdopen(fd,'w') as target:
        json.dump(value,target)
        target.flush(); os.fsync(target.fileno())
        if 'SUDO_UID' in os.environ:
            os.fchown(target.fileno(),int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID']))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime-dir',required=True)
    parser.add_argument('--output',required=True)
    args = parser.parse_args()
    os.umask(0o077)
    pat = os.environ.pop('ARTEX_LAB_PAT','')
    if os.geteuid() != 0:
        raise ValueError('trusted root bootstrap required')
    prepare_session(args.runtime_dir,args.output,pat)
    print('Optional broker session configured; secret values withheld')


if __name__ == '__main__':
    try: main()
    except Exception:
        raise SystemExit('Optional broker setup rejected; existing deployment not started by this helper') from None
