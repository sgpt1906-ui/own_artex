#!/usr/bin/env python3
"""Independent host-mode public Funnel fixture; no app/user data or credentials.

Binds a readiness-only localhost service. All other paths require authentication
(and are rejected). Probes a PUBLIC DNS address with explicit TLS SNI, avoiding
false success through MagicDNS/private Serve. Never emits node identity or URL.
"""
import ipaddress
import json
import os
import tempfile
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def command(args,timeout=20):
    return subprocess.run(args,capture_output=True,timeout=timeout)


PHASE="startup"

def main():
    global PHASE
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args): pass
        def do_GET(self):
            code=200 if self.path=='/api/ready' else 401
            raw=b'{"ready":true}' if code==200 else b'Unauthorized'
            self.send_response(code); self.send_header('Content-Length',str(len(raw)))
            self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(raw)
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        PHASE='private-status'
        status=json.loads(command(['tailscale','status','--json']).stdout)
        host=status.get('Self',{}).get('DNSName','').rstrip('.')
        import re
        if not re.fullmatch(r'[a-zA-Z0-9.-]+\.ts\.net',host): raise ValueError('private node identity unavailable')
        prewarm=os.environ.get('FIXTURE_PREFETCH_CERTIFICATE')=='true'
        warmup={'certificate_warmup_attempted':prewarm}
        if prewarm:
            PHASE='certificate-warmup'
            with tempfile.TemporaryDirectory(prefix='artex-cert-warm-') as temporary:
                try:
                    cert=command(['sudo','tailscale','cert','--cert-file',temporary+'/node.crt','--key-file',temporary+'/node.key',host],timeout=90)
                    warmup['certificate_warmup_succeeded']=cert.returncode==0
                    text=cert.stderr.decode(errors='ignore').lower()
                    warmup['certificate_warmup_rate_limited']=any(value in text for value in ('rate limit','too many certificates','retry-after'))
                    warmup['certificate_warmup_service_error']=any(value in text for value in ('500 internal','502 bad','503 service'))
                except subprocess.TimeoutExpired:warmup['certificate_warmup_timeout']=True
            print('::notice title=Host Funnel certificate warmup::'+json.dumps(warmup))
        PHASE='configure'
        configured=command(['sudo','tailscale','funnel','--bg','http://127.0.0.1:'+str(server.server_port)])
        if configured.returncode: raise ValueError('host Funnel command rejected')
        PHASE='public-probe'
        caps=status.get('Self',{}).get('Capabilities',[])
        capmap=status.get('Self',{}).get('CapMap',{})
        capability_names=[value for value in caps if isinstance(value,str)] if isinstance(caps,list) else []
        if isinstance(capmap,dict): capability_names+=list(capmap)
        context={**warmup,'self_online':status.get('Self',{}).get('Online'),
                 'funnel_capability':any('funnel' in value.lower() for value in capability_names),
                 'https_capability':any('https' in value.lower() and '/cap/https' in value.lower() for value in capability_names),
                 'health_warning_count':len(status.get('Health') or [])}
        deadline=time.monotonic()+180; success=False; last={'http':'000','exit':'not_probed'}
        while time.monotonic()<deadline:
            dns=command(['dig','+short','@1.1.1.1',host,'A'],timeout=10)
            addresses=[]
            for line in dns.stdout.decode(errors='ignore').splitlines():
                try:
                    value=ipaddress.ip_address(line.strip())
                    if value.version==4 and value.is_global: addresses.append(str(value))
                except ValueError: pass
            if addresses:
                resolve=host+':443:'+addresses[0]
                response=command(['curl','--noproxy','*','--resolve',resolve,'-sS','-o','/dev/null',
                    '-w','%{http_code}','--connect-timeout','5','--max-time','10','https://'+host+'/api/ready'])
                code=response.stdout.decode(errors='ignore')
                errors=response.stderr.decode(errors='ignore').lower()
                last={'http':code if code.isdigit() and len(code)==3 else 'unknown','exit':response.returncode,
                      'tls_error_syscall':'ssl_error_syscall' in errors,
                      'tls_alert_internal':'internal error' in errors,
                      'tls_handshake_failure':'handshake failure' in errors,
                      'tls_unexpected_eof':'unexpected eof' in errors}
                if response.returncode==0 and code=='200':
                    root=command(['curl','--noproxy','*','--resolve',resolve,'-sS','-o','/dev/null','-w','%{http_code}',
                                  '--max-time','10','https://'+host+'/'])
                    if root.returncode!=0 or root.stdout!=b'401': raise ValueError('fixture root authentication gate mismatch')
                    success=True; break
            time.sleep(3)
        if not success and not prewarm:
            import tempfile
            with tempfile.TemporaryDirectory(prefix='artex-cert-probe-') as temporary:
                try:
                    cert=command(['sudo','tailscale','cert','--cert-file',temporary+'/node.crt','--key-file',temporary+'/node.key',host],timeout=30)
                    context['certificate_probe_succeeded']=cert.returncode==0
                    text=cert.stderr.decode(errors='ignore').lower()
                    context['certificate_probe_rate_limit']=any(value in text for value in ('rate limit','too many certificates','retry-after'))
                    context['certificate_probe_permission_denied']=any(value in text for value in ('access denied','permission denied','not permitted'))
                    context['certificate_probe_not_supported']=any(value in text for value in ('does not support getting tls certs','not enabled for your tailnet','https is not enabled'))
                    context['certificate_probe_domain_rejected']=any(value in text for value in ('invalid domain','not a valid domain','domain is not allowed','valid domains'))
                    context['certificate_probe_acme_error']='acme' in text and 'error' in text
                    context['certificate_probe_server_error']=any(value in text for value in ('500 internal','503 service','502 bad'))
                except subprocess.TimeoutExpired: context['certificate_probe_timeout']=True
        print('::notice title=Host Funnel fixture::'+json.dumps({'public_dns_forced':True,'ready':success,'root_auth_gate_verified':success,**last,**context}))
        if not success: raise ValueError('public host-mode Funnel readiness failed')
    finally:
        command(['sudo','tailscale','funnel','--https=443','off'])
        server.shutdown(); server.server_close()

if __name__=='__main__':
    try: main()
    except Exception:
        print('::error title=Host Funnel fixture::Fixed phase '+PHASE+' failed; private identity withheld')
        raise SystemExit(1) from None
