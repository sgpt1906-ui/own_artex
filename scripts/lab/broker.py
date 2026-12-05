#!/usr/bin/env python3
"""Narrow internal workflow dispatcher. No sample execution or generic GitHub proxy.

Secrets come from broker-only files, never from API inputs. This service must not
be exposed through Funnel. Its caller token is distinct from the GitHub PAT.
"""
import argparse
import hmac
import json
import os
import re
import sqlite3
import stat
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler
from transport import BoundedServer
from pathlib import Path

MAX_BODY = 4096
PROFILES = {"windows-preflight": "lab-preflight.yml", "android-preflight": "lab-preflight.yml"}


class Rejected(ValueError):
    pass


class DispatchUncertain(Exception):
    """A request may have reached GitHub. Never automatically redispatch it."""


def canonical_id(value):
    if not isinstance(value, str):
        raise Rejected("invalid session ID")
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise Rejected("invalid session ID") from None
    if parsed.version != 4 or str(parsed) != value:
        raise Rejected("session ID must be a canonical random UUID4")
    return value


def read_secret(path):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise Rejected("secret must be a regular owner-only file")
    value = path.read_text().strip()
    if not value or len(value) > 4096 or any(c.isspace() for c in value):
        raise Rejected("invalid secret file")
    return value


def load_policy(path):
    policy = json.loads(Path(path).read_text())
    if set(policy) != {"repository", "ref", "max_dispatches_per_hour"}:
        raise Rejected("invalid broker policy")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", policy["repository"]):
        raise Rejected("invalid repository")
    # Fixed branch selected by operator. Caller cannot change it.
    if policy["ref"] != "main":
        raise Rejected("initial preflight requires main")
    limit = policy["max_dispatches_per_hour"]
    if type(limit) is not int or not 1 <= limit <= 100:
        raise Rejected("invalid dispatch safety rate")
    return policy


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GitHub:
    def __init__(self, repository, ref, pat):
        self.repository, self.ref, self._pat = repository, ref, pat
        # Never inherit ambient proxies; never forward auth through redirects.
        self._http = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def _request(self, method, path, payload=None):
        body = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request('https://api.github.com/repos/'+self.repository+path,
            body, method=method, headers={
                'Authorization': 'Bearer '+self._pat,
                'Accept': 'application/vnd.github+json',
                'Content-Type': 'application/json',
                'X-GitHub-Api-Version': '2022-11-28',
                'User-Agent': 'artex-lab-broker',
            })
        try:
            with self._http.open(request, timeout=20) as response:
                raw = response.read(4*1024*1024+1)
                if len(raw)>4*1024*1024:
                    raise DispatchUncertain()
                return response.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404, 422, 429):
                raise Rejected('GitHub rejected operation; operator action required') from None
            raise DispatchUncertain() from None
        except (OSError, ValueError, urllib.error.URLError):
            raise DispatchUncertain() from None

    def dispatch(self, profile, session_id):
        status, _ = self._request('POST', f'/actions/workflows/{PROFILES[profile]}/dispatches',
                                  {'ref':self.ref, 'inputs':{'session_id':session_id, 'profile':profile}})
        if status != 204:
            raise DispatchUncertain()

    def find_run(self, profile, session_id):
        status, result = self._request('GET', f'/actions/workflows/{PROFILES[profile]}/runs?event=workflow_dispatch&branch={self.ref}&per_page=100')
        if status != 200 or not isinstance(result, dict):
            raise DispatchUncertain()
        runs = result.get('workflow_runs', [])
        if not isinstance(runs, list):
            raise DispatchUncertain()
        matches = [run for run in runs if isinstance(run, dict)
                   and run.get('display_title') == 'Lab preflight '+session_id
                   and run.get('event') == 'workflow_dispatch' and run.get('head_branch') == self.ref
                   and run.get('path') == '.github/workflows/'+PROFILES[profile]
                   and isinstance(run.get('actor'), dict)
                   and run['actor'].get('login', '').lower() == self.repository.split('/')[0].lower()]
        if len(matches)>1:
            raise Rejected('multiple matching runs; operator reconciliation required')
        if not matches:
            return None
        run = matches[0]
        if type(run.get('id')) is not int or run['id']<=0:
            raise DispatchUncertain()
        statuses = {'requested','waiting','pending','queued','in_progress','completed'}
        conclusions = {'success','failure','cancelled','timed_out','action_required','neutral','skipped','startup_failure','stale',None}
        return {'run_id':run['id'], 'remote_status':run.get('status') if run.get('status') in statuses else 'unknown',
                'conclusion':run.get('conclusion') if run.get('conclusion') in conclusions else 'unknown'}

    def cancel(self, run_id):
        if type(run_id) is not int or run_id<=0:
            raise Rejected('invalid owned run')
        status, _ = self._request('POST', f'/actions/runs/{run_id}/cancel', {})
        if status != 202:
            raise DispatchUncertain()


class Broker:
    def __init__(self, database, github, dispatch_limit=20):
        self.github, self.limit = github, dispatch_limit
        self.lock = threading.Lock()
        self.db = sqlite3.connect(database, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, profile TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL)")
        columns = {row[1] for row in self.db.execute('PRAGMA table_info(sessions)')}
        for column, kind in [('run_id','INTEGER'),('remote_status','TEXT'),('conclusion','TEXT')]:
            if column not in columns:
                self.db.execute(f'ALTER TABLE sessions ADD COLUMN {column} {kind}')
        # A crash during dispatch is ambiguous. Preserve rather than retry it.
        self.db.execute("UPDATE sessions SET state='uncertain' WHERE state='dispatching'")
        self.db.commit()

    def get(self, session_id):
        canonical_id(session_id)
        with self.lock:
            row = self.db.execute("SELECT profile,state,run_id,remote_status,conclusion FROM sessions WHERE id=?", (session_id,)).fetchone()
        if not row:
            return None
        return {"session_id": session_id, "profile": row[0], "state": row[1],
                "run_id": row[2], "remote_status": row[3], "conclusion": row[4]}

    def submit(self, data):
        if not isinstance(data, dict) or set(data) != {"session_id", "profile"}:
            raise Rejected("only session_id and profile are accepted")
        sid = canonical_id(data["session_id"])
        profile = data["profile"]
        if not isinstance(profile, str) or profile not in PROFILES:
            raise Rejected("profile unavailable")
        with self.lock:
            row = self.db.execute("SELECT profile,state,run_id,remote_status,conclusion FROM sessions WHERE id=?", (sid,)).fetchone()
            if row:
                if row[0] != profile:
                    raise Rejected("session ID already belongs to another profile")
                return {"session_id": sid, "profile": row[0], "state": row[1],
                        "run_id": row[2], "remote_status": row[3], "conclusion": row[4]}
            count = self.db.execute("SELECT count(*) FROM sessions WHERE created>?", (time.time()-3600,)).fetchone()[0]
            if count >= self.limit:
                raise Rejected("dispatch safety rate reached")
            self.db.execute("INSERT INTO sessions(id,profile,state,created) VALUES (?,?,?,?)", (sid, profile, "dispatching", time.time()))
            self.db.commit()
        try:
            self.github.dispatch(profile, sid)
            state = "dispatched"
        except Rejected:
            state = "rejected"
        except Exception:
            # Includes timeouts and unexpected client errors: no blind retries.
            state = "uncertain"
        with self.lock:
            self.db.execute("UPDATE sessions SET state=? WHERE id=?", (state, sid))
            self.db.commit()
        return self.get(sid)

    def refresh(self, session_id):
        result = self.get(session_id)
        if not result:
            raise Rejected('unknown session')
        if result['state'] == 'rejected':
            return result
        remote = self.github.find_run(result['profile'], session_id)
        if remote:
            if result['run_id'] is not None and result['run_id'] != remote['run_id']:
                raise Rejected('run identity conflict')
            with self.lock:
                self.db.execute('UPDATE sessions SET run_id=?,remote_status=?,conclusion=? WHERE id=?',
                    (remote['run_id'],remote['remote_status'],remote['conclusion'],session_id))
                self.db.commit()
        return self.get(session_id)

    def cancel(self, session_id):
        result = self.refresh(session_id)
        if result['remote_status'] == 'completed':
            return result
        if result['run_id'] is None:
            raise Rejected('run not yet correlated; no cancellation attempted')
        self.github.cancel(result['run_id'])
        with self.lock:
            self.db.execute("UPDATE sessions SET state='cancellation_requested' WHERE id=?", (session_id,))
            self.db.commit()
        return self.get(session_id)


def handler(broker, caller_token):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *args):
            pass  # Never log paths, identifiers, headers or client input.

        def reply(self, status, body):
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def authorized(self):
            supplied = self.headers.get("Authorization", "")
            # Compare bytes so arbitrary Unicode headers cannot cause an exception.
            return hmac.compare_digest(supplied.encode(), ("Bearer " + caller_token).encode())

        def do_GET(self):
            if not self.authorized():
                return self.reply(401, {"error": "unauthorized"})
            if self.path == "/v1/capabilities":
                return self.reply(200, {"profiles": list(PROFILES), "sample_execution": False, "live_transport": False})
            if not self.path.startswith("/v1/sessions/"):
                return self.reply(404, {"error": "not found"})
            try:
                result = broker.get(self.path.removeprefix("/v1/sessions/"))
            except Rejected:
                return self.reply(400, {"error": "invalid session ID"})
            self.reply(200 if result else 404, result or {"error": "not found"})

        def do_POST(self):
            if not self.authorized():
                return self.reply(401, {"error": "unauthorized"})
            action = None
            if self.path.startswith('/v1/sessions/'):
                pieces = self.path.removeprefix('/v1/sessions/').split('/')
                if len(pieces) == 2 and pieces[1] in ('refresh','cancel'):
                    action = pieces
            if self.path != '/v1/sessions' and action is None:
                return self.reply(404, {'error':'not found'})
            try:
                if self.headers.get("Transfer-Encoding"):
                    raise Rejected("chunked requests not supported")
                if self.headers.get_content_type() != "application/json":
                    raise Rejected("JSON required")
                lengths = self.headers.get_all('Content-Length', [])
                if len(lengths) != 1:
                    raise Rejected('ambiguous request framing')
                size = int(lengths[0])
                if not 0 < size <= MAX_BODY:
                    raise Rejected("invalid body length")
                raw = self.rfile.read(size)
                if len(raw) != size:
                    raise Rejected('short body')
                def unique_object(pairs):
                    result = {}
                    for key, value in pairs:
                        if key in result:
                            raise Rejected('duplicate JSON key')
                        result[key] = value
                    return result
                def invalid_constant(value):
                    raise Rejected('nonfinite JSON value')
                data = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
                if action:
                    if data != {}:
                        raise Rejected('operation takes no parameters')
                    result = getattr(broker, action[1])(action[0])
                else:
                    result = broker.submit(data)
            except DispatchUncertain:
                return self.reply(503, {"error":"remote status uncertain"})
            except (ValueError, UnicodeError, RecursionError, OSError):
                return self.reply(400, {"error": "invalid or disallowed request"})
            except Exception:
                return self.reply(503, {"error": "broker unavailable"})
            self.reply(202, result)
    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--policy", required=True)
    parser.add_argument("--pat-file", required=True)
    parser.add_argument("--caller-token-file", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8791)
    args = parser.parse_args()
    os.umask(0o077)
    policy = load_policy(args.policy)
    pat, token = read_secret(args.pat_file), read_secret(args.caller_token_file)
    if len(token) < 32 or hmac.compare_digest(pat, token):
        raise Rejected("caller token must be independent and at least 32 characters")
    state = Path(args.state_dir)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.is_symlink() or state.stat().st_mode & 0o077:
        raise Rejected("state directory must be private")
    database = state / "broker.db"
    if database.is_symlink():
        raise Rejected("state database must not be a symlink")
    broker = Broker(database, GitHub(policy["repository"], policy["ref"], pat), policy["max_dispatches_per_hour"])
    server = BoundedServer((args.bind, args.port), handler(broker, token))
    server.daemon_threads = True
    server.timeout = 10
    server.serve_forever()


if __name__ == "__main__":
    main()
