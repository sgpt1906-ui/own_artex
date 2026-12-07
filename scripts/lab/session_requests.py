"""Retry-stable session reservation for caller/browser recovery.

This does not dispatch a worker, enable dynamic execution or accept guest paths.
The immutable request body and derived session are reserved in one transaction.
"""
import hashlib
import time
import uuid

from evidence_store import encoded
from quarantine import opaque

class SessionRequests:
    def __init__(self,controller):
        self.controller=controller;self.store=controller.evidence
        with self.store.lock,self.store.db:
            self.store.db.execute('''CREATE TABLE IF NOT EXISTS session_requests(
 id TEXT PRIMARY KEY,digest TEXT NOT NULL,session TEXT NOT NULL UNIQUE,created INTEGER NOT NULL)''')

    def reserve(self,request_id,task_id,profile,sample_id):
        opaque(request_id);opaque(task_id)
        dynamic=profile in ('android-offline','android-network','windows-host')
        if profile not in ('static','android-fixture') and not (dynamic and self.controller.dynamic.available(profile)):
            raise ValueError('available session profile required')
        if profile=='static' or dynamic:self.controller.samples.item(opaque(sample_id))
        elif sample_id is not None:raise ValueError('fixture reservation cannot accept a submitted file')
        raw=encoded({'task_id':task_id,'profile':profile,'sample_id':sample_id})
        digest=hashlib.sha256(raw).hexdigest()
        identity=str(uuid.UUID(bytes=hashlib.sha256(('manual-session:'+request_id).encode()).digest()[:16],version=4))
        store=self.store
        with store.lock,store.db:
            # Serialize the read/insert decision across independent controller
            # connections too, not merely threads sharing this Python lock.
            store.db.execute('BEGIN IMMEDIATE')
            previous=store.db.execute('SELECT digest,session FROM session_requests WHERE id=?',(request_id,)).fetchone()
            if previous:
                if previous!=(digest,identity):raise ValueError('session reservation request identity conflict')
                return {**store.session(identity),'request_id':request_id,'existing':True}
            store._capacity(len(raw)+8192);now=int(time.time())
            store.db.execute('INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)',
                             (identity,task_id,sample_id,profile,'requested',now,now,0))
            store.db.execute('INSERT INTO session_requests VALUES (?,?,?,?)',(request_id,digest,identity,now))
            store._event(identity,'session.created',{'profile':profile,'state':'requested','request_id':request_id})
            return {**store.session(identity),'request_id':request_id,'existing':False}
