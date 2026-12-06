#!/usr/bin/env python3
"""Actions trusted bootstrap for a single harmless allocated Android worker.

Reads a separately scoped Actions secret, writes only session-scoped config,
never prints origins/identities/tokens. Does not start emulator or controller.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from analysis_scheduler import worker_token
from quarantine import opaque
from provision_analysis import private_write


def private_origin(value):
    origin=urlsplit(value)
    if origin.scheme not in ('http','https') or not origin.hostname or origin.username or origin.password or origin.query or origin.fragment or origin.path not in ('','/'):
        raise ValueError('fixed private controller origin required')
    host=origin.hostname
    try: private=ipaddress.ip_address(host) in ipaddress.ip_network('100.64.0.0/10')
    except ValueError: private=host.endswith('.ts.net') and len(host.split('.'))>=4
    if not private: raise ValueError('tailnet-only controller origin required')
    if origin.scheme=='http':
        try: address=ipaddress.ip_address(host)
        except ValueError: raise ValueError('HTTP requires literal encrypted tailnet IP') from None
        if address not in ipaddress.ip_network('100.64.0.0/10'): raise ValueError('private address required')
    if origin.port not in (None,8793): raise ValueError('fixed private controller port required')
    return value.rstrip('/')


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--session-id',required=True)
    parser.add_argument('--output',required=True);args=parser.parse_args();os.umask(0o077)
    sid=opaque(args.session_id);master=os.environ.pop('ARTEX_WORKER_DERIVATION_KEY','')
    origin=private_origin(os.environ.pop('ARTEX_ALLOCATED_CONTROLLER_ORIGIN',''))
    output=Path(args.output)
    if not output.is_absolute() or any(p.is_symlink() for p in output.parents): raise ValueError('private absolute output required')
    private_write(output,{'origin':origin,'session_id':sid,'token':worker_token(master,sid)})
    print('Private session-scoped harmless worker configuration written; identities withheld')

if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit('Allocated worker configuration rejected; private details withheld') from None
