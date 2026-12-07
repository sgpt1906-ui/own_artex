#!/usr/bin/env python3
"""Independent peer TCP/TLS/HTTP diagnostics, no credentials or policy changes.

Trusted fixed private-origin configuration only. Raw DNS, hostnames, certificate
contents, headers and response bodies are never emitted. This is not a phone
browser, ACL audit, authentication audit or proof of actual UI rendering.
BUILD ONLY: do not execute before the implementation phase has ended.
"""
import argparse
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
from urllib.parse import urlsplit

TAILNET=ipaddress.ip_network('100.64.0.0/10')


def origin(value):
    parsed=urlsplit(value)
    if (parsed.scheme not in ('http','https') or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ('','/') or not parsed.hostname
            or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ts\.net',parsed.hostname)
            or parsed.port not in (None,443 if parsed.scheme=='https' else 80)):
        raise ValueError('fixed canonical private Serve origin required')
    return parsed.hostname,443 if parsed.scheme=='https' else 80,parsed.scheme=='https'


def collect(value):
    hostname,port,tls=origin(value)
    result={'schema_version':1,'transport':'https' if tls else 'explicit_tailnet_http',
            'independent_peer':True,'dns_tailnet_only':False,'tcp_connected':False,'tls_verified':False,
            'root_http_replied':False,'application_ready_http_200':False,
            'phone_browser_verified':False,'browser_rendering_verified':False,'access_policy_audited':False,
            'authentication_audited':False,'response_content_disclosed':False}
    try:
        addresses=socket.getaddrinfo(hostname,port,socket.AF_INET,socket.SOCK_STREAM)
    except (OSError,UnicodeError):return {**result,'category':'peer_dns_unavailable'}
    ips=sorted({row[4][0] for row in addresses})
    if not ips or len(ips)>8 or any(ipaddress.ip_address(ip) not in TAILNET for ip in ips):
        return {**result,'category':'peer_dns_not_exclusively_tailnet'}
    result['dns_tailnet_only']=True
    context=ssl.create_default_context() if tls else None
    # All network destinations come from this one validated resolution. Do not
    # re-resolve, follow redirects, inherit proxies or send authentication.
    def request(path):
        sock=socket.create_connection((ips[0],port),timeout=8)
        result['tcp_connected']=True
        connection=None
        try:
            if tls:
                sock=context.wrap_socket(sock,server_hostname=hostname)
                result['tls_verified']=True
            sock.settimeout(8)
            connection=http.client.HTTPConnection(hostname,port,timeout=8)
            connection.sock=sock
            connection.request('GET',path,headers={'Connection':'close','Accept':'application/json' if path=='/api/ready' else 'text/html'})
            response=connection.getresponse()
            status=response.status
            # Only bounded discard. Neither returned body nor headers are used
            # as instructions, serialized into output or accepted as redirects.
            response.read(65536)
            return status
        finally:
            if connection is not None:connection.close()
            else:sock.close()
    try:
        result['root_http_replied']=request('/') in (200,301,302,303,307,308,401,403)
        result['application_ready_http_200']=request('/api/ready')==200
    except ssl.SSLCertVerificationError:return {**result,'category':'peer_tls_certificate_verification_failed'}
    except ssl.SSLError:return {**result,'category':'peer_tls_handshake_failed'}
    except (TimeoutError,socket.timeout):return {**result,'category':'peer_http_timeout' if result['tcp_connected'] else 'peer_tcp_timeout'}
    except ConnectionRefusedError:return {**result,'category':'peer_tcp_refused'}
    except (OSError,http.client.HTTPException):return {**result,'category':'peer_http_or_transport_unavailable'}
    category='peer_private_http_ready' if result['root_http_replied'] and result['application_ready_http_200'] else 'peer_application_response_not_ready'
    return {**result,'category':category}


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--github-notice',action='store_true')
    args=parser.parse_args()
    try:result=collect(os.environ.pop('ARTEX_PRIVATE_UI_PROBE_ORIGIN',''))
    except Exception:result={'schema_version':1,'category':'private_peer_probe_configuration_rejected','phone_browser_verified':False}
    prefix='::notice title=Independent private access diagnostics::' if args.github_notice else ''
    print(prefix+json.dumps(result,sort_keys=True))
    return 0 if result.get('category')=='peer_private_http_ready' else 1


if __name__=='__main__':raise SystemExit(main())
