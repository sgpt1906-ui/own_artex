#!/usr/bin/env python3
"""Owned inert private HTTPS fixture. No Drive/PAT/LLM/user data.

Uses one ephemeral host-mode node; this is not proof of another peer's ACL or
production Docker sidecar. No insecure TLS, public endpoint or DNS fallback.
"""
import ipaddress
import json
import os
import subprocess
import tempfile
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from serve_policy import validate

PHASE='startup'

def command(args,timeout=25):
    result=subprocess.run(args,capture_output=True,timeout=timeout)
    if result.returncode:raise ValueError('fixed fixture command failed')
    return result.stdout


def main():
    global PHASE
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            body=b'OWNED PRIVATE FIXTURE'
            self.send_response(200 if self.path=='/api/ready' else 401)
            self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    transport=os.environ.get('FIXTURE_TRANSPORT','https')
    if transport not in ('https','http'):raise ValueError('explicit fixture transport required')
    port='443' if transport=='https' else '80'
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        PHASE='status'
        status=json.loads(command(['tailscale','status','--json']))
        if status.get('BackendState')!='Running':raise ValueError('node not running')
        node=status['Self'];host=node['DNSName'].rstrip('.')
        addresses=[str(ipaddress.ip_address(value)) for value in node.get('TailscaleIPs',[]) if ipaddress.ip_address(value).version==4 and ipaddress.ip_address(value) in ipaddress.ip_network('100.64.0.0/10')]
        if not addresses:raise ValueError('tailnet IPv4 unavailable')
        target='http://127.0.0.1:'+str(server.server_port)
        PHASE='configure'
        command(['sudo','tailscale','funnel','reset'])
        command(['sudo','tailscale','serve','--bg','--'+transport+'='+port,target])
        validate(json.loads(command(['tailscale','serve','status','--json'])),host,target,transport)
        PHASE='private-'+transport
        deadline=time.monotonic()+120;ready=False;last={}
        while time.monotonic()<deadline:
            # Force the node's private address, preserving HTTPS SNI and normal
            # public-CA certificate verification. Never connect via public DNS.
            args=['curl','--noproxy','*','--resolve',host+':'+port+':'+addresses[0],'-sS','-o','/dev/null','-w','%{http_code}','--max-time','8']
            try:
                probe=subprocess.run(args+[transport+'://'+host+'/api/ready'],capture_output=True,timeout=12)
                text=probe.stderr.decode(errors='ignore').lower()
                last={'curl_exit':probe.returncode if probe.returncode in (0,6,7,28,35,60) else 'other',
                      'http_200':probe.stdout==b'200','tls_internal_alert':'internal error' in text,
                      'tls_trust_error':'certificate' in text and ('unable' in text or 'self-signed' in text)}
                if probe.returncode==0 and probe.stdout==b'200':
                    if command(args+[transport+'://'+host+'/api/tasks'],12)!=b'401':raise ValueError('fixture auth gate failed')
                    ready=True;break
            except (ValueError,subprocess.TimeoutExpired):pass
            time.sleep(2)
        if not ready and transport=='https':
            with tempfile.TemporaryDirectory(prefix='artex-private-cert-') as directory:
                try:
                    cert=subprocess.run(['sudo','tailscale','cert','--cert-file',directory+'/node.crt','--key-file',directory+'/node.key',host],capture_output=True,timeout=20)
                    text=cert.stderr.decode(errors='ignore').lower()
                    last.update({'certificate_succeeded':cert.returncode==0,
                        'certificate_service_error':any(marker in text for marker in ('500 internal','502 bad','503 service')),
                        'certificate_rate_limit':any(marker in text for marker in ('rate limit','too many certificates','retry-after')),
                        'certificate_permission_error':any(marker in text for marker in ('access denied','permission denied','not permitted')),
                        'certificate_https_disabled':any(marker in text for marker in ('https is not enabled','not enabled for your tailnet','does not support getting tls certs'))})
                except subprocess.TimeoutExpired:last['certificate_timeout']=True
            print('::notice title=Private Serve TLS diagnosis::'+json.dumps(last,sort_keys=True))
            raise ValueError('private TLS not observed')
        if not ready:raise ValueError('private HTTP unavailable; no fallback')
        print('PASS: owned fixture private '+transport.upper()+' 200 and protected path 401, public Funnel disabled; production UI and peer ACLs not attested')
    finally:
        # Revoke listener even on failed proof; action post-step logs node out.
        try:command(['sudo','tailscale','serve','reset'])
        finally:server.shutdown();server.server_close()

if __name__=='__main__':
    try:main()
    except Exception:
        print('::error title=Private Serve fixture::Fixed phase '+PHASE+' failed; private identity/output withheld; no public or insecure fallback')
        raise SystemExit(1) from None
