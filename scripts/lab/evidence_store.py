#!/usr/bin/env python3
"""Private session/evidence journal. No network, credentials or sample execution.

SQLite holds small structured records; immutable blobs are atomically published
before their index rows. Orphans consume quota until explicit maintenance.
"""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
import time
import uuid

from quarantine import opaque, QuarantineError

STATES = {
    'requested': {'starting','cancelled','failed'},
    'starting': {'ready','cancelled','failed','lost'},
    'ready': {'active','draining','cancelled','failed','lost'},
    'active': {'draining','cancelled','failed','lost'},
    'draining': {'finished','failed','lost','cancelled'},
    'lost': {'draining','failed','cancelled'},
    'finished': set(), 'failed': set(), 'cancelled': set(),
}
MAX_RECORD = 64*1024


def encoded(value):
    raw = json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    if len(raw)>MAX_RECORD: raise ValueError('record capacity exceeded')
    return raw


class EvidenceStore:
    def __init__(self,root,max_bytes=4*1024**3,max_blob=32*1024**2,max_objects=100000,recover=False):
        self.root = Path(root)
        if not self.root.is_absolute() or any(p.is_symlink() for p in (self.root,*self.root.parents)):
            raise ValueError('private evidence root required')
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        st = self.root.stat()
        if st.st_uid != os.getuid() or st.st_mode & 0o077: raise ValueError('private owned evidence root required')
        self.blobs = self.root/'blobs'; self.blobs.mkdir(mode=0o700,exist_ok=True)
        if self.blobs.is_symlink(): raise ValueError('invalid blob directory')
        self.max_bytes,self.max_blob,self.max_objects = max_bytes,max_blob,max_objects
        database = self.root/'evidence.sqlite3'
        if database.is_symlink(): raise ValueError('invalid evidence database')
        self.db = sqlite3.connect(database,check_same_thread=False)
        os.chmod(database,0o600)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, task_id TEXT NOT NULL, sample_id TEXT, profile TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS event_session ON events(session,seq);
CREATE INDEX IF NOT EXISTS session_catalog_order ON sessions(created DESC,id ASC);
CREATE INDEX IF NOT EXISTS session_catalog_task ON sessions(task_id,created DESC,id ASC);
CREATE INDEX IF NOT EXISTS session_catalog_sample ON sessions(sample_id,created DESC,id ASC);
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, session TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT NOT NULL, length INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS blob_catalog_session ON blobs(session,id);
CREATE TABLE IF NOT EXISTS durable(singleton INTEGER PRIMARY KEY CHECK(singleton=1), sequence INTEGER NOT NULL, committed INTEGER NOT NULL, bundle_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS batches(id TEXT PRIMARY KEY, session TEXT NOT NULL, digest TEXT NOT NULL, operations TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS worker_keys(session TEXT PRIMARY KEY, digest TEXT NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY, session TEXT NOT NULL, digest TEXT NOT NULL, method TEXT NOT NULL, params TEXT NOT NULL, state TEXT NOT NULL, result TEXT, created INTEGER NOT NULL, updated INTEGER NOT NULL);
''')
        self.db.commit()
        self.lock = threading.RLock()
        # A claimed operation may have performed an external action before a crash.
        # Preserve ambiguity, never automatically put it back in the queue.
        if recover:
            self.db.execute("UPDATE operations SET state='ambiguous' WHERE state='running'")
        self.db.commit()

    def _capacity(self,extra=0):
        files = list(self.root.glob('blobs/*'))
        used = sum(p.lstat().st_size for p in files)
        used += sum(p.lstat().st_size for p in self.root.glob('evidence.sqlite3*'))
        if len(files)>=self.max_objects or used+extra>self.max_bytes:
            raise ValueError('evidence storage pressure')

    def _event(self,sid,kind,body,*,emergency=False):
        raw = encoded(body).decode()
        if emergency:
            # Quota backpressure must not prevent a bounded terminal stop from
            # being journaled. SQLite/disk errors still propagate; no durability
            # is claimed without the same-transaction event sequence.
            if kind!='session.state' or set(body)!={'previous','state'} or body['state'] not in ('cancelled','failed'):
                raise ValueError('fixed terminal emergency event required')
        else:self._capacity(len(raw)+4096)
        cursor = self.db.execute('INSERT INTO events(session,kind,body,created) VALUES (?,?,?,?)',
                                 (sid,kind,raw,int(time.time())))
        return cursor.lastrowid

    def create(self,task_id,profile,sample_id=None,session_id=None):
        opaque(task_id)
        if sample_id is not None: opaque(sample_id)
        if profile not in ('static','android-fixture','windows-fixture','android-offline','android-network','windows-host'):
            raise ValueError('profile unavailable')
        sid = opaque(session_id) if session_id is not None else str(uuid.uuid4()); now = int(time.time())
        with self.lock,self.db:
            self._capacity(8192)
            self.db.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)',
                            (sid,task_id,sample_id,profile,'requested',now,now,0))
            self._event(sid,'session.created',{'profile':profile,'state':'requested'})
        return self.session(sid)

    def session(self,sid):
        opaque(sid)
        with self.lock:
            row = self.db.execute('SELECT * FROM sessions WHERE id=?',(sid,)).fetchone()
            if not row: raise ValueError('session unavailable')
            return dict(zip(('session_id','task_id','sample_id','profile','state','created','updated','revision'),row))

    def list_sessions(self,task_id=None):
        if task_id is not None: opaque(task_id)
        with self.lock:
            query = 'SELECT id FROM sessions'
            params = ()
            if task_id: query += ' WHERE task_id=?'; params = (task_id,)
            rows = self.db.execute(query+' ORDER BY created DESC,id LIMIT 100',params).fetchall()
            return [self.session(row[0]) for row in rows]

    def session_catalog(self,after=None,task_id=None,sample_id=None,profile=None):
        """Stable newest-first keyset discovery; never offsets into a moving list."""
        if task_id is not None:opaque(task_id)
        if sample_id is not None:opaque(sample_id)
        if profile is not None and profile not in ('static','android-fixture','windows-fixture','android-offline','android-network','windows-host'):
            raise ValueError('fixed session profile required')
        clauses=[];params=[]
        for field,value in (('task_id',task_id),('sample_id',sample_id),('profile',profile)):
            if value is not None:clauses.append(field+'=?');params.append(value)
        if after is not None:
            if not isinstance(after,dict) or set(after)!={'created_at','session_id'} or type(after['created_at']) is not int or not 0<=after['created_at']<2**63:
                raise ValueError('typed session cursor required')
            opaque(after['session_id'])
            clauses.append('(created<? OR (created=? AND id>?))')
            params.extend((after['created_at'],after['created_at'],after['session_id']))
        where=' WHERE '+' AND '.join(clauses) if clauses else ''
        with self.lock:
            rows=self.db.execute('SELECT id,created FROM sessions'+where+' ORDER BY created DESC,id ASC LIMIT 101',tuple(params)).fetchall()
            page=rows[:100]
            return {'sessions':[self.session(row[0]) for row in page],'has_more':len(rows)>100,
                    'next_after':{'created_at':page[-1][1],'session_id':page[-1][0]} if page else after,
                    'order':'created_desc_session_id_asc','snapshot_isolation':False}

    def transition(self,sid,state,revision):
        if type(revision) is not int: raise ValueError('revision required')
        with self.lock,self.db:
            current = self.session(sid)
            if revision != current['revision'] or state not in STATES.get(current['state'],set()):
                raise ValueError('state conflict')
            changed = self.db.execute('UPDATE sessions SET state=?,updated=?,revision=revision+1 WHERE id=? AND revision=? AND state=?',
                            (state,int(time.time()),sid,revision,current['state'])).rowcount
            if changed != 1: raise ValueError('state conflict')
            if state in ('cancelled','failed'):
                self.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(int(time.time()),sid))
            self._event(sid,'session.state',{'previous':current['state'],'state':state},emergency=state in ('cancelled','failed'))
        return self.session(sid)

    def event(self,sid,kind,body):
        if kind not in ('observation','log','heartbeat','warning','report','evidence.risk'):
            raise ValueError('event kind unavailable')
        with self.lock,self.db:
            self.session(sid)
            return {'sequence':self._event(sid,kind,body)}

    def events(self,sid,after=0):
        if type(after) is not int or after<0: raise ValueError('invalid cursor')
        with self.lock:
            self.session(sid)
            rows = self.db.execute('SELECT seq,kind,body,created FROM events WHERE session=? AND seq>? ORDER BY seq LIMIT 100',
                                   (sid,after)).fetchall()
            selected=[]; used=0
            for row in rows:
                size=len(row[2].encode())+256
                if selected and used+size>256*1024: break
                selected.append(row); used+=size
            return {'events':[{'sequence':r[0],'kind':r[1],'body':json.loads(r[2]),'created':r[3],'untrusted':True} for r in selected],
                    'cursor':selected[-1][0] if selected else after,'has_more':len(selected)<len(rows) or len(rows)==100,
                    'durability':self.durability()}

    def put_blob(self,sid,kind,source,length,sha256):
        if kind not in ('screenshot','log','ui-tree','report','file','manifest'):
            raise ValueError('invalid evidence kind')
        if type(length) is not int or not 0<=length<=self.max_blob: raise ValueError('blob size policy')
        if not isinstance(sha256,str) or len(sha256)!=64 or any(c not in '0123456789abcdef' for c in sha256):
            raise ValueError('invalid integrity declaration')
        identity = str(uuid.uuid4()); stage = self.blobs/('.part-'+identity); final = self.blobs/identity
        with self.lock:
            self.session(sid); self._capacity(length+8192)
            fd = os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            count = 0; digest = hashlib.sha256()
            try:
                with os.fdopen(fd,'wb') as target:
                    while count<length:
                        chunk = source.read(min(256*1024,length-count))
                        if not chunk: raise ValueError('incomplete evidence')
                        count += len(chunk); digest.update(chunk); target.write(chunk)
                    if digest.hexdigest()!=sha256: raise ValueError('evidence integrity mismatch')
                    target.flush(); os.fsync(target.fileno())
                os.rename(stage,final)
                directory = os.open(self.blobs,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(directory)
                finally: os.close(directory)
                with self.db:
                    self.db.execute('INSERT INTO blobs VALUES (?,?,?,?,?,?)',
                                    (identity,sid,kind,sha256,length,int(time.time())))
                    sequence = self._event(sid,'evidence.created',{'blob_id':identity,'kind':kind,'length':length,'sha256':sha256})
                return {'blob_id':identity,'kind':kind,'sequence':sequence,'length':length,'sha256':sha256}
            finally: stage.unlink(missing_ok=True)

    def blob(self,sid,identity):
        opaque(identity)
        with self.lock:
            self.session(sid)
            row = self.db.execute('SELECT kind,sha256,length FROM blobs WHERE id=? AND session=?',(identity,sid)).fetchone()
            if not row: raise ValueError('evidence unavailable')
            path = self.blobs/identity
            if path.is_symlink() or path.stat().st_size!=row[2]: raise ValueError('evidence unavailable')
            return {'blob_id':identity,'kind':row[0],'sha256':row[1],'length':row[2]},path

    def artifact_catalog(self,sid,after='',kind=None):
        opaque(sid)
        if not isinstance(after,str):raise ValueError('artifact cursor must be a string')
        if after:opaque(after)
        if kind is not None and kind not in ('screenshot','log','ui-tree','report','file','manifest'):
            raise ValueError('fixed evidence kind required')
        with self.lock:
            self.session(sid)
            query='SELECT id,kind,sha256,length,created FROM blobs WHERE session=? AND id>?'
            params=[sid,after]
            if kind is not None:query+=' AND kind=?';params.append(kind)
            rows=self.db.execute(query+' ORDER BY id LIMIT 101',params).fetchall();page=rows[:100]
            return {'artifacts':[{'blob_id':identity,'kind':item_kind,'sha256':sha,'length':length,'created_at':created,'untrusted':True}
                                 for identity,item_kind,sha,length,created in page],
                    'has_more':len(rows)>100,'next_after':page[-1][0] if page else after,
                    'order':'blob_id_asc','new_evidence_requires_first_page_refresh':True}

    def durability(self):
        with self.lock:
            row = self.db.execute('SELECT sequence,committed,bundle_id FROM durable WHERE singleton=1').fetchone()
            maximum = self.db.execute('SELECT coalesce(max(seq),0) FROM events').fetchone()[0]
            return {'local_sequence':maximum,'remote_sequence':row[0] if row else 0,
                    'remote_committed_at':row[1] if row else None,'bundle_id':row[2] if row else None,
                    'evidence_at_risk':maximum>(row[0] if row else 0)}

    def checkpoint(self,destination,deadline_seconds=120):
        """Online database snapshot + immutable-blob manifest; caller encrypts bundle."""
        if type(deadline_seconds) is not int or not 1<=deadline_seconds<=600:raise ValueError('checkpoint RPC deadline policy')
        deadline=time.monotonic()+deadline_seconds
        def progress(*_):
            if time.monotonic()>deadline:raise TimeoutError('online checkpoint deadline')
        destination = Path(destination)
        destination.mkdir(mode=0o700,parents=True,exist_ok=False)
        with self.lock:
            dbpath = destination/'evidence.sqlite3'
            from contextlib import closing
            with closing(sqlite3.connect(dbpath)) as target:
                self.db.backup(target,pages=128,progress=progress,sleep=.05)
                target.execute('PRAGMA journal_mode=DELETE')
                rows = target.execute('SELECT id,sha256,length FROM blobs ORDER BY id').fetchall()
                sequence = target.execute('SELECT coalesce(max(seq),0) FROM events').fetchone()[0]
            os.chmod(dbpath,0o600)
            manifest = {'version':1,'sequence':sequence,'created':int(time.time()),
                        'blobs':[{'id':r[0],'sha256':r[1],'length':r[2]} for r in rows]}
            (destination/'manifest.json').write_bytes(encoded_manifest(manifest))
            return manifest

    def acknowledge(self,sequence,bundle_id):
        opaque(bundle_id)
        if type(sequence) is not int or sequence<0: raise ValueError('invalid durable cursor')
        with self.lock,self.db:
            current = self.durability()
            if not current['remote_sequence']<=sequence<=current['local_sequence']: raise ValueError('durability conflict')
            self.db.execute('INSERT OR REPLACE INTO durable VALUES (1,?,?,?)',(sequence,int(time.time()),bundle_id))


def encoded_manifest(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
