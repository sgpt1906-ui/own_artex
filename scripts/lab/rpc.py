"""Versioned, session-bound live protocol for HARMLESS fixture operations only.

No shell/exec/debugger bridge exists here. Guest execution is a later gated
adapter. Transport must be private; bearer auth alone is not encryption.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

from broker import Rejected, canonical_id

MAX_CHUNK = 256 * 1024
MAX_TRANSFER = 32 * 1024 * 1024  # Bootstrap operational bound, not final sample policy.
MAX_SPOOL = 256 * 1024 * 1024
MAX_MESSAGE = 400 * 1024
MAX_LEDGER = 32 * 1024 * 1024


def integer(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise Rejected('invalid integer')
    return value


def exact(data, keys):
    if not isinstance(data, dict) or set(data) != set(keys):
        raise Rejected('invalid envelope')


class Engine:
    def __init__(self, directory, session_id, clock=time.time):
        self.session_id = canonical_id(session_id)
        self.clock = clock
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.is_symlink() or self.directory.stat().st_mode & 0o077:
            raise Rejected('private spool required')
        database = self.directory / 'worker.db'
        if database.is_symlink():
            raise Rejected('invalid database')
        self.db = sqlite3.connect(database, check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
        bound = self.db.execute("SELECT value FROM metadata WHERE key='session_id'").fetchone()
        if bound and bound[0] != self.session_id:
            self.db.close()
            raise Rejected('spool belongs to another session')
        self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('session_id',?)", (self.session_id,))
        self.db.execute('CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, digest TEXT NOT NULL, result TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS uploads (id TEXT PRIMARY KEY, size INTEGER, hash TEXT, received INTEGER, complete INTEGER)')
        self.db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY AUTOINCREMENT, value INTEGER NOT NULL)')
        self.db.commit()
        self.lock = threading.Lock()

    def handle(self, request):
        exact(request, ('version', 'session_id', 'operation_id', 'timestamp', 'method', 'params'))
        if type(request['version']) is not int or request['version'] != 1:
            raise Rejected('unsupported protocol')
        if request['session_id'] != self.session_id:
            raise Rejected('wrong session')
        operation = canonical_id(request['operation_id'])
        timestamp = integer(request['timestamp'], 0, 2**53)
        if abs(self.clock() - timestamp) > 60:
            raise Rejected('expired request')
        if not isinstance(request['method'], str) or not isinstance(request['params'], dict):
            raise Rejected('invalid operation')
        encoded = json.dumps(request, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        if len(encoded) > MAX_MESSAGE:
            raise Rejected('request too large')
        digest = hashlib.sha256(encoded).hexdigest()
        with self.lock:
            row = self.db.execute('SELECT digest,result FROM operations WHERE id=?', (operation,)).fetchone()
            if row:
                if row[0] != digest:
                    raise Rejected('operation ID conflict')
                return json.loads(row[1])
            count = self.db.execute('SELECT count(*) FROM operations').fetchone()[0]
            if count >= 10000:
                raise Rejected('fixture operation capacity reached')
            try:
                value = self._execute(request['method'], request['params'])
                result = {'version': 1, 'session_id': self.session_id, 'operation_id': operation, 'result': value}
                serialized = json.dumps(result)
                used = self.db.execute('SELECT coalesce(sum(length(result)),0) FROM operations').fetchone()[0]
                if len(serialized) > MAX_MESSAGE+4096 or used+len(serialized) > MAX_LEDGER:
                    raise Rejected('fixture response ledger capacity reached')
                self.db.execute('INSERT INTO operations VALUES (?,?,?)', (operation, digest, serialized))
                self.db.commit()
                return result
            except Exception:
                self.db.rollback()
                raise

    def _execute(self, method, params):
        if method == 'capabilities':
            exact(params, ())
            return {'fixture_only': True, 'sample_execution': False,
                    'methods': ['capabilities', 'fixture.observe', 'fixture.batch', 'events.read',
                                'transfer.begin', 'transfer.chunk', 'transfer.finish', 'transfer.read', 'operations.get'],
                    'max_transfer_bytes': MAX_TRANSFER, 'max_spool_bytes': MAX_SPOOL,
                    'max_response_ledger_bytes': MAX_LEDGER}
        if method == 'operations.get':
            exact(params, ('operation_id',))
            operation = canonical_id(params['operation_id'])
            row = self.db.execute('SELECT result FROM operations WHERE id=?', (operation,)).fetchone()
            return {'found': bool(row), 'operation': json.loads(row[0]) if row else None}
        if method == 'fixture.observe':
            exact(params, ())
            return self._observe()
        if method == 'fixture.batch':
            exact(params, ('steps',))
            steps = params['steps']
            if not isinstance(steps, list) or not 1 <= len(steps) <= 32:
                raise Rejected('invalid batch')
            # Validate every step before starting, not half way through mutation.
            for step in steps:
                exact(step, ('action', 'value'))
                if step['action'] not in ('advance', 'assert'):
                    raise Rejected('fixture action unavailable')
                integer(step['value'], 0, 1000)
            output = []
            for step in steps:
                if step['action'] == 'advance':
                    self.db.execute('INSERT INTO events(value) VALUES (?)', (step['value'],))
                elif self._observe()['value'] != step['value']:
                    raise Rejected('fixture assertion failed')
                output.append(self._observe())
            return {'observations': output}
        if method == 'events.read':
            exact(params, ('after',))
            cursor = integer(params['after'], 0, 2**53)
            rows = self.db.execute('SELECT seq,value FROM events WHERE seq>? ORDER BY seq LIMIT 100', (cursor,)).fetchall()
            return {'events': [{'sequence': row[0], 'value': row[1]} for row in rows],
                    'cursor': rows[-1][0] if rows else cursor}
        if method == 'transfer.begin':
            exact(params, ('length', 'sha256'))
            length = integer(params['length'], 0, MAX_TRANSFER)
            digest = params['sha256']
            if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
                raise Rejected('invalid digest')
            reserved = self.db.execute('SELECT coalesce(sum(size),0) FROM uploads').fetchone()[0]
            if reserved + length > MAX_SPOOL:
                raise Rejected('spool capacity reached')
            upload = str(uuid.uuid4())
            self.db.execute('INSERT INTO uploads VALUES (?,?,?,?,?)', (upload, length, digest, 0, 0))
            with self._file(upload, create=True):
                pass
            return {'upload_id': upload, 'offset': 0}
        if method in ('transfer.chunk', 'transfer.finish', 'transfer.read'):
            expected = {'transfer.chunk': ('upload_id', 'offset', 'data'),
                        'transfer.finish': ('upload_id',),
                        'transfer.read': ('upload_id', 'offset', 'length')}[method]
            exact(params, expected)
            upload = canonical_id(params['upload_id'])
            row = self.db.execute('SELECT size,hash,received,complete FROM uploads WHERE id=?', (upload,)).fetchone()
            if not row:
                raise Rejected('unknown transfer')
            size, digest, received, complete = row
            if method == 'transfer.chunk':
                offset = integer(params['offset'], 0, MAX_TRANSFER)
                if complete or offset != received or not isinstance(params['data'], str):
                    raise Rejected('invalid transfer offset/state')
                try:
                    chunk = base64.b64decode(params['data'], validate=True)
                except (ValueError, TypeError):
                    raise Rejected('invalid chunk encoding') from None
                if not 0 < len(chunk) <= MAX_CHUNK or received+len(chunk) > size:
                    raise Rejected('invalid chunk length')
                with self._file(upload) as target:
                    target.seek(offset)
                    target.write(chunk)
                    target.truncate(offset+len(chunk))
                    target.flush()
                    os.fsync(target.fileno())
                self.db.execute('UPDATE uploads SET received=? WHERE id=?', (received+len(chunk), upload))
                return {'upload_id': upload, 'offset': received+len(chunk)}
            if method == 'transfer.finish':
                if received != size:
                    raise Rejected('incomplete transfer')
                hasher = hashlib.sha256()
                with self._file(upload) as source:
                    while True:
                        chunk = source.read(MAX_CHUNK)
                        if not chunk:
                            break
                        hasher.update(chunk)
                    actual_size = source.tell()
                if actual_size != size or hasher.hexdigest() != digest:
                    raise Rejected('transfer integrity failed')
                self.db.execute('UPDATE uploads SET complete=1 WHERE id=?', (upload,))
                return {'upload_id': upload, 'verified': True, 'length': size}
            if not complete:
                raise Rejected('uncommitted transfer')
            offset = integer(params['offset'], 0, size)
            length = integer(params['length'], 1, MAX_CHUNK)
            with self._file(upload) as source:
                source.seek(offset)
                chunk = source.read(length)
            return {'upload_id': upload, 'offset': offset, 'data': base64.b64encode(chunk).decode(), 'eof': offset+len(chunk)==size}
        raise Rejected('operation unavailable')

    def _file(self, upload, create=False):
        # Caller never chooses a filename. Reject symlinks on supported hosts.
        flags = os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0)
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        fd = os.open(self.directory / (upload+'.blob'), flags, 0o600)
        return os.fdopen(fd, 'r+b')

    def _observe(self):
        row = self.db.execute('SELECT seq,value FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        return {'fixture': True, 'sequence': row[0] if row else 0, 'value': row[1] if row else 0}
