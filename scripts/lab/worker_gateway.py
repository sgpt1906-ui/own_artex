#!/usr/bin/env python3
"""Private worker-only HTTP gateway, never a public/caller ingress. BUILD ONLY.

Runs without credentials on an internal network. The trusted Tailscale sidecar
may privately forward its TCP 8793 to this service after independent ACL review.
The upstream controller validates expiring job/session tokens on every request.
No caller, sample-upload, provisioning, scheduler or infrastructure route exists.
"""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler
import time

from quarantine import opaque
from transport import BoundedServer


TOOL_ACTIONS=frozenset(('describe','read','heartbeat','complete','fail'))
DYNAMIC_ACTIONS=frozenset(('describe','read','heartbeat','claim','complete'))
FIXTURE_ACTIONS=frozenset(('claim','complete','event','blob'))
BLOB_KINDS=frozenset(('screenshot','log','ui-tree','report','file','manifest'))


def route(method,path,mode):
    if not isinstance(path,str) or len(path)>256 or any(c in path for c in ('?','#','%','\\')):raise ValueError('worker route unavailable')
    parts=path.split('/')
    if len(parts)<5 or parts[0]!='' or parts[1]!='v1':raise ValueError('worker route unavailable')
    opaque(parts[3])
    if parts[2]=='tool-worker' and mode in ('static','both','all') and len(parts)==5 and parts[4] in TOOL_ACTIONS and method=='POST':
        return 2*1024**2+4096 if parts[4]=='complete' else 65536
    if parts[2]=='dynamic-worker' and mode in ('dynamic','all'):
        if len(parts)==5 and parts[4] in DYNAMIC_ACTIONS and method=='POST':return 65536
        if len(parts)==6 and parts[4]=='blob' and parts[5] in BLOB_KINDS and method=='PUT':return 32*1024**2
    if parts[2]=='worker' and mode in ('fixture','both','all'):
        if len(parts)==5 and parts[4] in FIXTURE_ACTIONS and method=='POST':return 65536
        if len(parts)==6 and parts[4]=='blob' and parts[5] in BLOB_KINDS and method=='PUT':return 32*1024**2
    raise ValueError('worker route unavailable')


def handler(mode):
    class Handler(BaseHTTPRequestHandler):
        server_version='ARTEX-Private-Worker-Gateway/0.1';sys_version=''
        def setup(self):super().setup();self.connection.settimeout(30)
        def log_message(self,*_):pass
        def reply(self,status,raw):
            self.send_response(status);self.send_header('Content-Type','application/json')
            self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Content-Length',str(len(raw)));self.send_header('Connection','close');self.end_headers()
            self.close_connection=True;self.wfile.write(raw)
        def forward(self):
            upstream=None
            try:
                limit=route(self.command,self.path,mode)
                lengths=self.headers.get_all('Content-Length',[]);auth=self.headers.get_all('Authorization',[])
                if len(lengths)!=1 or self.headers.get('Transfer-Encoding') or len(auth)!=1:raise ValueError('ambiguous framing')
                length=int(lengths[0]);credential=auth[0]
                if not 0<length<=limit or not credential.startswith('Bearer ') or not 40<=len(credential[7:])<=512 or any(c.isspace() for c in credential[7:]):
                    raise ValueError('private scoped authority required')
                if self.command=='POST' and self.headers.get_content_type()!='application/json':raise ValueError('JSON required')
                deadline=time.monotonic()+120
                # Deliberately fixed internal destination. Neither a caller nor
                # a worker controls the scheme, hostname, port or proxy headers.
                upstream=http.client.HTTPConnection('lab-analysis',8793,timeout=40)
                upstream.putrequest(self.command,self.path,skip_accept_encoding=True)
                upstream.putheader('Authorization',credential);upstream.putheader('Content-Length',str(length))
                upstream.putheader('Content-Type','application/json' if self.command=='POST' else 'application/octet-stream')
                if self.command=='PUT':
                    digests=self.headers.get_all('X-Content-SHA256',[])
                    if len(digests)!=1 or len(digests[0])!=64 or any(c not in '0123456789abcdef' for c in digests[0]):raise ValueError('upload identity required')
                    upstream.putheader('X-Content-SHA256',digests[0])
                upstream.endheaders();remaining=length
                while remaining:
                    if time.monotonic()>deadline:raise ValueError('private worker request deadline')
                    raw=self.rfile.read(min(65536,remaining))
                    if not raw:raise ValueError('short worker body')
                    upstream.send(raw);remaining-=len(raw)
                response=upstream.getresponse()
                if response.status not in (200,400,401,503) or response.getheader('Transfer-Encoding'):raise ValueError('unexpected private upstream response')
                expected=response.getheader('Content-Length')
                if expected is None or not expected.isdigit() or int(expected)>1024*1024:raise ValueError('worker response capacity')
                raw=response.read(int(expected)+1)
                if len(raw)!=int(expected):raise ValueError('short worker response')
                # Never forward redirects, upstream cookies, headers or origins.
                self.reply(response.status,raw)
            except ValueError:self.reply(400,b'{"error":"private worker request rejected"}')
            except Exception:self.reply(503,b'{"error":"private worker gateway unavailable"}')
            finally:
                if upstream is not None:upstream.close()
        do_POST=forward
        do_PUT=forward
    return Handler


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--mode',choices=('static','fixture','both','dynamic','all'),required=True)
    args=parser.parse_args()
    server=BoundedServer(('0.0.0.0',8793),handler(args.mode))
    try:server.serve_forever()
    finally:server.server_close()

if __name__=='__main__':main()
