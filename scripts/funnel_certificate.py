#!/usr/bin/env python3
"""Opt-in public-Funnel certificate warm-up candidate. BUILD ONLY / UNVERIFIED.

Requests a certificate once, before exposing application traffic, to separate
certificate issuance from first-connection lazy TLS setup. Does not change DNS,
ACLs, account settings or exposure mode; never silently switches to Serve.
A remote certificate-service failure still needs operator/provider resolution.
Private node names, certificate bytes and keys are never printed.
"""
import argparse
import json
import os
import re
import subprocess
import uuid


def run(compose,*args,timeout=45):
    result=subprocess.run(['docker','compose','-f',compose,'exec','-T','tailscale',*args],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout)
    if len(result.stdout)>1024*1024 or len(result.stderr)>65536:raise ValueError('private command output capacity')
    return result


def category(text):
    text=text.lower()
    if any(value in text for value in ('rate limit','retry-after','too many certificates')):return 'issuance_rate_limit'
    if any(value in text for value in ('permission denied','access denied','not permitted')):return 'certificate_permission'
    if any(value in text for value in ('https is not enabled','not enabled for your tailnet','does not support getting tls certs')):return 'tailnet_https_configuration'
    if any(value in text for value in ('invalid domain','not a valid domain','valid domains')):return 'node_domain_configuration'
    if any(value in text for value in ('500 internal','502 bad','503 service')):return 'certificate_service_error'
    if 'acme' in text and 'error' in text:return 'certificate_authority_error'
    return 'certificate_request_rejected'


def warm(compose):
    value=run(compose,'tailscale','status','--json')
    if value.returncode:raise ValueError('private_status_unavailable')
    status=json.loads(value.stdout);host=status.get('Self',{}).get('DNSName','').rstrip('.')
    if status.get('BackendState')!='Running' or not re.fullmatch(r'[a-zA-Z0-9.-]+\.ts\.net',host):
        raise ValueError('node_not_ready')
    directory='/tmp/artex-certificate-'+str(uuid.uuid4())
    created=run(compose,'mkdir','-m','700',directory)
    if created.returncode:raise ValueError('private_certificate_staging_unavailable')
    try:
        result=run(compose,'tailscale','cert','--cert-file',directory+'/node.crt','--key-file',directory+'/node.key',host,timeout=90)
        if result.returncode:raise ValueError(category(result.stderr.decode(errors='ignore')))
    finally:
        # Only our fixed private staging directory is removed. tailscaled's own
        # state/certificate cache is left intact. No reset/rejoin/cert retry loop.
        run(compose,'rm','-f',directory+'/node.crt',directory+'/node.key')
        run(compose,'rmdir',directory)
    return {'certificate_warmed':True,'public_tls_verified':False,'configuration_changed':False}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--compose-file',required=True);args=parser.parse_args()
    if os.environ.get('TS_PREFETCH_CERTIFICATE')!='true':raise ValueError('explicit_certificate_warmup_opt_in_required')
    warm(args.compose_file)
    print('Funnel certificate requested before exposure; public TLS has not yet been established by this step')

if __name__=='__main__':
    try:main()
    except ValueError as exc:
        safe={'private_status_unavailable','node_not_ready','private_certificate_staging_unavailable',
              'issuance_rate_limit','certificate_permission','tailnet_https_configuration',
              'node_domain_configuration','certificate_service_error','certificate_authority_error',
              'certificate_request_rejected','explicit_certificate_warmup_opt_in_required'}
        label=str(exc) if str(exc) in safe else 'warmup_unavailable'
        raise SystemExit('Funnel certificate warm-up failed: '+label+'; node identity and private output withheld') from None
    except Exception:raise SystemExit('Funnel certificate warm-up unavailable; private details withheld') from None
