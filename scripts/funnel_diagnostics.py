#!/usr/bin/env python3
"""Coarse trusted-host Funnel diagnostics. Never emits DNS names, IPs or bodies.

Only used after readiness failure. Does not alter Tailscale configuration or
weaken readiness/authentication. Inputs are the current node hostname and local
Funnel-status JSON; neither input is copied to logs/artifacts.
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys


def addresses(raw):
    result = []
    for line in raw.splitlines()[:128]:
        try: value = ipaddress.ip_address(line.split()[0])
        except (ValueError, IndexError): continue
        if value not in result: result.append(value)
    return result[:16]


def classify(values):
    return {'dns_addresses':len(values),
            'ipv4_public':any(v.version == 4 and v.is_global for v in values),
            'ipv6_public':any(v.version == 6 and v.is_global for v in values),
            'tailnet_ipv4':any(v.version == 4 and v in ipaddress.ip_network('100.64.0.0/10') for v in values),
            'non_global_addresses':any(not v.is_global for v in values)}


def config_summary(raw):
    try:
        data = json.loads(raw)
        if not isinstance(data,dict): return {'funnel_status_readable':False}
        allow = data.get('AllowFunnel')
        return {'funnel_status_readable':True,
                'funnel_enabled':any(value is True for value in allow.values()) if isinstance(allow,dict) else False,
                'web_configured':bool(data.get('Web')), 'tcp_configured':bool(data.get('TCP'))}
    except (ValueError, TypeError): return {'funnel_status_readable':False}


def tcp(values, family):
    selected = [value for value in values if value.version == family][:2]
    if not selected: return 'no_address'
    statuses = []
    for value in selected:
        try:
            with socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_STREAM) as sock:
                sock.settimeout(3)
                sock.connect((str(value),443))
            return 'connected'
        except TimeoutError: statuses.append('timeout')
        except OSError: statuses.append('unreachable')
    return 'timeout' if 'timeout' in statuses else 'unreachable'


def curl_probe(hostname, family, env):
    try:
        result = subprocess.run(['curl','-'+str(family),'--noproxy','*','-s','-o','/dev/null',
                                  '-w','%{http_code}|%{time_connect}|%{time_appconnect}|%{time_starttransfer}','--connect-timeout','3','--max-time','5',
                                  'https://'+hostname+'/api/ready'],capture_output=True,timeout=7,env=env)
        pieces = result.stdout.decode('ascii',errors='ignore').split('|')
        code = pieces[0]
        timing = [float(value) for value in pieces[1:]] if len(pieces) == 4 else [0,0,0]
        return {'http':code if re.fullmatch(r'[0-9]{3}',code) else 'unknown',
                'tcp_connected':timing[0] > 0, 'tls_handshake_complete':timing[1] > 0,
                'response_started':timing[2] > 0,
                'exit':result.returncode if result.returncode in (0,5,6,7,28,35,60) else 'other'}
    except (OSError, subprocess.TimeoutExpired): return {'http':'unknown','exit':'timeout_or_unavailable'}


def emit(value):
    print("::notice title=Funnel diagnostics::"+json.dumps(value,sort_keys=True))


def log_summary(raw):
    text = raw.lower()
    derp_lines = [line for line in text.splitlines() if 'derp' in line]
    return {'log_mentions_rate_limit':any(value in text for value in ('rate limit','too many certificates','retry-after')),
            'log_mentions_certificate_failure':any(value in text for value in ('error getting cert','failed to get cert','acme: error','getcert failed')),
            'log_mentions_derp_activity':bool(derp_lines),
            'log_mentions_derp_error':any(any(marker in line for marker in ('failed','error','timeout','timed out','unexpected eof','connection reset')) for line in derp_lines),
            **{'log_category_'+key:any(value in text for value in values) for key,values in {
                'tls_timeout':('tls handshake timeout',),
                'trust_failure':('x509:','certificate signed by unknown authority'),
                'connection_reset':('connection reset by peer',),
                'unexpected_eof':('unexpected eof',),
                'io_timeout':('i/o timeout',),
                'deadline':('context deadline exceeded',),
                'dns_failure':('no such host',),
                'proxy_failure':('proxyconnect',),
                'websocket':('websocket',),
                'funnel_ingress':('funnel connection','ingress connection'),
            }.items()}}


def local_context(env):
    path = os.environ.get('ARTEX_COMPOSE_FILE','docker-compose.deploy.yml')
    command = ['docker','compose','-f',path]
    result = {}
    try:
        logs = subprocess.run([*command,'logs','--no-color','--tail','150','tailscale'],capture_output=True,timeout=10,env=env)
        result.update(log_summary(logs.stdout.decode(errors='ignore')[:1048576]+logs.stderr.decode(errors='ignore')[:1048576]))
    except (OSError,subprocess.TimeoutExpired): result['local_logs_available'] = False
    try:
        probe = subprocess.run([*command,'exec','-T','tailscale','tailscale','netcheck','--format=json'],capture_output=True,timeout=20,env=env)
        data = json.loads(probe.stdout)
        result['netcheck_readable'] = True
        for key in ('UDP','IPv4','IPv6','MappingVariesByDestIP'):
            if type(data.get(key)) is bool: result['netcheck_'+key] = data[key]
        result['netcheck_derp_reachable'] = bool(data.get('RegionLatency'))
    except (OSError,subprocess.TimeoutExpired,ValueError,TypeError): result['netcheck_readable'] = False
    return result


def main():
    hostname = os.environ.pop('ARTEX_FUNNEL_HOST','')
    if len(hostname) > 253 or not re.fullmatch(r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+ts\.net',hostname):
        emit({'diagnostics':'hostname_validation_failed'}); return
    env = {'PATH':os.environ.get('PATH','/usr/bin:/bin'),'LANG':'C'}
    result = config_summary(sys.stdin.buffer.read(262145)[:262144])
    result['proxy_environment_present'] = any(os.environ.get(key) for key in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy'))
    try:
        dns = subprocess.run(['getent','ahosts',hostname],capture_output=True,timeout=7,env=env)
        values = addresses(dns.stdout.decode(errors='ignore')[:65536])
        result.update(classify(values))
        result['tcp_ipv4'],result['tcp_ipv6'] = tcp(values,4),tcp(values,6)
    except (OSError, subprocess.TimeoutExpired): result['dns_probe'] = 'timeout_or_unavailable'
    result.update(local_context(env))
    result['direct_ipv4'] = curl_probe(hostname,4,env)
    result['direct_ipv6'] = curl_probe(hostname,6,env)
    emit(result)


if __name__ == '__main__':
    try: main()
    except Exception:
        emit({'diagnostics':'unavailable_private_details_withheld'})
