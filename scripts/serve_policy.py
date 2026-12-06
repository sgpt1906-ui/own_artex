#!/usr/bin/env python3
"""Validate exact private Serve configuration, without disclosing its identity.

Configuration admission is not an ACL audit, app password proof or TLS probe.
Never changes Tailscale configuration or silently falls back between modes.
"""
import argparse
import json
import re
import sys


def validate(data,hostname,target):
    if not isinstance(hostname,str) or not re.fullmatch(r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+ts\.net',hostname):
        raise ValueError('canonical tailnet DNS identity required')
    if not isinstance(data,dict) or set(data)-{'TCP','Web','AllowFunnel','Foreground','ETag'}:
        raise ValueError('unreviewed Serve configuration shape')
    allow=data.get('AllowFunnel',{})
    if not isinstance(allow,dict) or any(value is not False for value in allow.values()):
        raise ValueError('public Funnel must be absent or explicitly disabled')
    if data.get('Foreground'):raise ValueError('unreviewed foreground exposure')
    if data.get('TCP')!={'443':{'HTTPS':True}}:
        raise ValueError('exact HTTPS listener required; no raw TCP/HTTP listeners')
    expected={hostname+':443':{'Handlers':{'/':{'Proxy':target}}}}
    if data.get('Web')!=expected:raise ValueError('exact private app proxy required; no extra hosts/paths/files')
    return {'private_serve_config_verified':True,'public_funnel_enabled':False,
            'app_authentication_verified':False,'tailnet_acl_verified':False,'tls_reachability_verified':False}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--hostname',required=True);parser.add_argument('--target',required=True)
    args=parser.parse_args();raw=sys.stdin.buffer.read(262145)
    if len(raw)>262144:raise ValueError('Serve configuration size policy')
    validate(json.loads(raw),args.hostname,args.target)
    print('PASS: exact private HTTPS Serve proxy configured; public Funnel disabled; reachability/authentication require separate observations',file=sys.stderr)

if __name__=='__main__':
    try:main()
    except Exception:
        print('::error title=Private Serve::Configuration rejected; private identity withheld; no fallback exposure',file=sys.stderr)
        raise SystemExit(1) from None
