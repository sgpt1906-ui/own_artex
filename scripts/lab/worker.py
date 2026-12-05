#!/usr/bin/env python3
"""Private HTTP adapter for authenticated, non-executing live fixture RPC."""
import argparse
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler

from broker import Rejected, read_secret
from rpc import Engine, MAX_MESSAGE
from transport import BoundedServer



def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Rejected('duplicate JSON key')
        result[key] = value
    return result


def handler(engine, token):
    class Handler(BaseHTTPRequestHandler):
        server_version = 'ARTEX-Fixture/1'
        sys_version = ''

        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *args):
            pass

        def reply(self, code, data):
            raw = json.dumps(data).encode()
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            supplied = self.headers.get('Authorization', '').encode()
            if not hmac.compare_digest(supplied, ('Bearer '+token).encode()):
                return self.reply(401, {'error': 'unauthorized'})
            if self.path != '/v1/rpc':
                return self.reply(404, {'error': 'not found'})
            try:
                lengths = self.headers.get_all('Content-Length', [])
                if len(lengths) != 1 or self.headers.get('Transfer-Encoding'):
                    raise Rejected('ambiguous request framing')
                size = int(lengths[0])
                if not 0 < size <= MAX_MESSAGE or self.headers.get_content_type() != 'application/json':
                    raise Rejected('invalid request')
                data = self.rfile.read(size)
                if len(data) != size:
                    raise Rejected('short body')
                request = json.loads(data, object_pairs_hook=unique_object,
                                     parse_constant=lambda _: (_ for _ in ()).throw(Rejected('invalid JSON')))
                result = engine.handle(request)
            except (ValueError, UnicodeError, RecursionError, OSError):
                return self.reply(400, {'error': 'invalid or disallowed operation'})
            except Exception:
                return self.reply(503, {'error': 'worker unavailable'})
            self.reply(200, result)
    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--session-id', required=True)
    parser.add_argument('--token-file', required=True)
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8792)
    args = parser.parse_args()
    os.umask(0o077)
    token = read_secret(args.token_file)
    if len(token) < 32:
        raise Rejected('independent random session token required')
    engine = Engine(args.state_dir, args.session_id)
    BoundedServer((args.bind, args.port), handler(engine, token)).serve_forever()


if __name__ == '__main__':
    main()
