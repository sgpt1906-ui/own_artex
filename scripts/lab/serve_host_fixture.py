#!/usr/bin/env python3
"""Owned inert private HTTPS fixture. No Drive/PAT/LLM/user data.

Uses one ephemeral host-mode node; this is not proof of another peer's ACL or
production Docker sidecar. No insecure TLS, public endpoint or DNS fallback.
"""
import ipaddress
import json
import subprocess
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
        command(['sudo','tailscale','serve','--bg',target])
        validate(json.loads(command(['tailscale','serve','status','--json'])),host,target)
        PHASE='private-tls'
        deadline=time.monotonic()+120;ready=False
        while time.monotonic()<deadline:
            # Force the node's private address, preserving HTTPS SNI and normal
            # public-CA certificate verification. Never connect via public DNS.
            args=['curl','--noproxy','*','--resolve',host+':443:'+addresses[0],'-sS','-o','/dev/null','-w','%{http_code}','--max-time','8']
            try:
                if command(args+['https://'+host+'/api/ready'],12)==b'200':
                    if command(args+['https://'+host+'/api/tasks'],12)!=b'401':raise ValueError('fixture auth gate failed')
                    ready=True;break
            except (ValueError,subprocess.TimeoutExpired):pass
            time.sleep(2)
        if not ready:raise ValueError('private TLS not observed')
        print('PASS: owned fixture private HTTPS 200 and protected path 401, public Funnel disabled; production UI and peer ACLs not attested')
    finally:
        # Revoke listener even on failed proof; action post-step logs node out.
        try:command(['sudo','tailscale','serve','reset'])
        finally:server.shutdown();server.server_close()

if __name__=='__main__':
    try:main()
    except Exception:
        print('::error title=Private Serve fixture::Fixed phase '+PHASE+' failed; private identity/output withheld; no public or insecure fallback')
        raise SystemExit(1) from None
