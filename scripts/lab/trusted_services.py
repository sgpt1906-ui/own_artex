#!/usr/bin/env python3
"""Local trusted-host service leases, not guest readiness/containment proof.

No HTTP endpoint or credential. Only coarse capability names are returned.
Heartbeat rows are ephemeral operational metadata; restore clears them.
"""
import json
import threading
import time
import uuid

NAMES=frozenset(('allocator','static-base','static-toolbox','static-allocator','dynamic-allocator'))


def initialize(store):
    with store.lock,store.db:
        store.db.execute('''CREATE TABLE IF NOT EXISTS trusted_services(
 name TEXT PRIMARY KEY,owner TEXT NOT NULL,enabled INTEGER NOT NULL,updated INTEGER NOT NULL,capabilities TEXT NOT NULL)''')


def status(store):
    with store.lock:
        exists=store.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='trusted_services'").fetchone()
        if not exists:return {}
        rows=store.db.execute('SELECT name,enabled,updated,capabilities FROM trusted_services').fetchall()
    now=int(time.time());result={}
    for name,enabled,updated,capabilities in rows:
        if name not in NAMES:continue
        elapsed=now-updated;age=max(0,elapsed)
        result[name]={'host_service_active':bool(enabled and 0<=elapsed<=45),'heartbeat_age_seconds':age,
                      'capabilities':json.loads(capabilities),'guest_ready_implied':False,'containment_verified':False}
    return result

class Lease:
    def __init__(self,store,name,capabilities):
        if name not in NAMES or not isinstance(capabilities,list) or any(not isinstance(value,str) or len(value)>64 for value in capabilities):
            raise ValueError('fixed trusted service capability metadata required')
        self.store,self.name,self.capabilities=store,name,json.dumps(capabilities);self.owner=str(uuid.uuid4())
        self.stop=threading.Event();self.thread=None;initialize(store)

    def touch(self):
        with self.store.lock,self.store.db:
            self.store.db.execute('INSERT OR REPLACE INTO trusted_services VALUES (?,?,1,?,?)',
                                 (self.name,self.owner,int(time.time()),self.capabilities))

    def start(self):
        self.touch()
        def heartbeat():
            while not self.stop.wait(15):
                try:self.touch()
                except Exception:pass
        self.thread=threading.Thread(target=heartbeat,daemon=True);self.thread.start();return self

    def close(self):
        self.stop.set()
        if self.thread is not None:self.thread.join(timeout=20)
        with self.store.lock,self.store.db:
            self.store.db.execute('UPDATE trusted_services SET enabled=0,updated=? WHERE name=? AND owner=?',
                                 (int(time.time()),self.name,self.owner))

    def __enter__(self):return self.start()
    def __exit__(self,*_):self.close()
