#!/usr/bin/env python3
"""Experimental private analysis controller. Default-off, no PAT/Drive authority.

Caller and worker tokens are independently provisioned by trusted bootstrap.
Only harmless Android fixture operations may be queued. Static sessions never
implicitly become dynamic sessions. No arbitrary shell/URL/dispatch interface.
"""
import argparse
import base64
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import time
import threading
import uuid
from http.server import BaseHTTPRequestHandler

from evidence_store import EvidenceStore, encoded
from quarantine import Store, opaque
from transport import BoundedServer
from worker import unique_object

ACTIONS = {
    'fixture.prepare':set(), 'fixture.launch':set(), 'fixture.observe':set(),
    'fixture.advance':set(), 'fixture.screen':set(), 'fixture.logs':set(),
    'fixture.reset':set(), 'fixture.stop':set(),
}


def exact(value,keys):
    if not isinstance(value,dict) or set(value)!=set(keys): raise ValueError('invalid request shape')


class Controller:
    def __init__(self,root,workspace):
        self.root = Path(root)
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.samples = Store(self.root/'samples')
        self.evidence = EvidenceStore(self.root/'evidence',recover=True)
        self.workspace = Path(workspace)
        self.upload_lock = threading.Lock()

    def reconcile(self,stale_seconds=120):
        if type(stale_seconds) is not int or stale_seconds<60: raise ValueError('heartbeat grace policy')
        store=self.evidence; now=int(time.time()); lost=0
        with store.lock,store.db:
            rows=store.db.execute("SELECT id,updated FROM sessions WHERE profile='android-fixture' AND state IN ('starting','ready','active')").fetchall()
            for sid,updated in rows:
                last=store.db.execute("SELECT max(created) FROM events WHERE session=? AND kind='heartbeat'",(sid,)).fetchone()[0]
                if now-max(updated,last or updated)<=stale_seconds: continue
                store.db.execute("UPDATE sessions SET state='lost',revision=revision+1,updated=? WHERE id=?",(now,sid))
                store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE session=? AND state='running'",(now,sid))
                store._event(sid,'evidence.risk',{'message':'Worker heartbeat lost; in-flight actions are ambiguous and will not be replayed'})
                lost+=1
        return {'sessions_marked_lost':lost}

    def submit(self,sid,operation_id,method,params):
        opaque(operation_id)
        if method not in ACTIONS: raise ValueError('action unavailable')
        exact(params,ACTIONS[method])
        raw = encoded({'method':method,'params':params})
        digest = hashlib.sha256(raw).hexdigest()
        store = self.evidence
        with store.lock,store.db:
            session = store.session(sid)
            row = store.db.execute('SELECT session,digest FROM operations WHERE id=?',(operation_id,)).fetchone()
            if row:
                if row!=(sid,digest): raise ValueError('operation identity conflict')
                return self.operation(sid,operation_id)
            if session['profile']!='android-fixture' or session['state'] not in ('requested','starting','ready','active'):
                raise ValueError('session not accepting actions')
            store._capacity(len(raw)+8192)
            now = int(time.time())
            store.db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)',
                             (operation_id,sid,digest,method,json.dumps(params),'queued',None,now,now))
            store._event(sid,'operation.queued',{'operation_id':operation_id,'method':method})
        return self.operation(sid,operation_id)

    def batch(self,sid,batch_id,steps):
        opaque(batch_id)
        if not isinstance(steps,list) or not 1<=len(steps)<=32 or any(not isinstance(step,str) or step not in ACTIONS for step in steps) or ('fixture.stop' in steps[:-1]):
            raise ValueError('invalid fixture macro')
        digest=hashlib.sha256(encoded(steps)).hexdigest()
        store=self.evidence
        with store.lock,store.db:
            session=store.session(sid)
            previous=store.db.execute('SELECT session,digest,operations FROM batches WHERE id=?',(batch_id,)).fetchone()
            if previous:
                if previous[:2]!=(sid,digest): raise ValueError('macro identity conflict')
                return {'batch_id':batch_id,'operation_ids':json.loads(previous[2]),'queued':False,'existing':True}
            if session['profile']!='android-fixture' or session['state'] not in ('requested','starting','ready','active'):
                raise ValueError('session not accepting macros')
            store._capacity(len(steps)*8192)
            operations=[]; now=int(time.time())
            for index,method in enumerate(steps):
                identity=str(uuid.UUID(bytes=hashlib.sha256((batch_id+':'+str(index)).encode()).digest()[:16],version=4))
                operation_digest=hashlib.sha256(encoded({'method':method,'params':{}})).hexdigest()
                store.db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)',
                                 (identity,sid,operation_digest,method,'{}','queued',None,now,now))
                operations.append(identity)
            store.db.execute('INSERT INTO batches VALUES (?,?,?,?)',(batch_id,sid,digest,json.dumps(operations)))
            store._event(sid,'batch.queued',{'batch_id':batch_id,'operation_ids':operations,'steps':steps})
            return {'batch_id':batch_id,'operation_ids':operations,'queued':True,'existing':False}

    def operation(self,sid,identity):
        opaque(identity)
        with self.evidence.lock:
            self.evidence.session(sid)
            row = self.evidence.db.execute('SELECT id,method,state,result,created,updated FROM operations WHERE id=? AND session=?',
                                          (identity,sid)).fetchone()
            if not row: raise ValueError('operation unavailable')
            return {'operation_id':row[0],'method':row[1],'state':row[2],
                    'result':json.loads(row[3]) if row[3] else None,'created':row[4],'updated':row[5],'untrusted':True}

    def claim(self,sid):
        store = self.evidence
        with store.lock,store.db:
            session = store.session(sid)
            if session['state'] in ('cancelled','failed','finished','lost','draining'):
                return {'operation':None,'stop':True}
            # One external action in flight. Lost claim responses remain ambiguous;
            # they are never handed out again automatically.
            if store.db.execute("SELECT 1 FROM operations WHERE session=? AND state IN ('running','ambiguous')",(sid,)).fetchone():
                return {'operation':None,'blocked':True}
            row = store.db.execute("SELECT id,method,params FROM operations WHERE session=? AND state='queued' ORDER BY created,rowid LIMIT 1",(sid,)).fetchone()
            if not row: return {'operation':None}
            changed=store.db.execute("UPDATE operations SET state='running',updated=? WHERE id=? AND state='queued'",(int(time.time()),row[0])).rowcount
            if changed!=1: raise ValueError('claim conflict')
            if session['state']=='requested':
                store.db.execute("UPDATE sessions SET state='starting',revision=revision+1,updated=? WHERE id=? AND state='requested'",(int(time.time()),sid))
                store._event(sid,'session.state',{'previous':'requested','state':'starting'})
            store._event(sid,'operation.claimed',{'operation_id':row[0]})
            return {'operation':{'operation_id':row[0],'method':row[1],'params':json.loads(row[2])}}

    def complete(self,sid,identity,state,result):
        opaque(identity)
        if state not in ('succeeded','failed'): raise ValueError('invalid operation outcome')
        raw = encoded(result).decode()
        store = self.evidence
        with store.lock,store.db:
            previous = self.operation(sid,identity)
            if previous['state'] in ('succeeded','failed'):
                if previous['state']!=state or encoded(previous['result']).decode()!=raw:
                    raise ValueError('completion conflict')
                return previous
            if previous['state'] not in ('running','ambiguous'): raise ValueError('operation not claimed')
            store._capacity(len(raw)+8192)
            store.db.execute('UPDATE operations SET state=?,result=?,updated=? WHERE id=? AND session=?',
                             (state,raw,int(time.time()),identity,sid))
            store._event(sid,'operation.completed',{'operation_id':identity,'state':state})
            session=store.session(sid)
            if state=='failed' and session['state'] in ('requested','starting','ready','active'):
                store.db.execute("UPDATE sessions SET state='failed',revision=revision+1,updated=? WHERE id=?",(int(time.time()),sid))
                store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(int(time.time()),sid))
                store._event(sid,'session.state',{'previous':session['state'],'state':'failed'})
                session=store.session(sid)
            desired={'fixture.prepare':'ready','fixture.launch':'active','fixture.stop':'draining'}.get(previous['method'])
            from evidence_store import STATES
            if state=='succeeded' and desired in STATES.get(session['state'],set()):
                store.db.execute('UPDATE sessions SET state=?,revision=revision+1,updated=? WHERE id=?',(desired,int(time.time()),sid))
                store._event(sid,'session.state',{'previous':session['state'],'state':desired})
                if desired=='draining':
                    store.db.execute("UPDATE sessions SET state='finished',revision=revision+1,updated=? WHERE id=?",(int(time.time()),sid))
                    store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(int(time.time()),sid))
                    store._event(sid,'session.state',{'previous':'draining','state':'finished'})
        return self.operation(sid,identity)


def read_config(path):
    path = Path(path)
    if path.is_symlink() or path.stat().st_mode & 0o077: raise ValueError('private config required')
    data = json.loads(path.read_text())
    exact(data,('caller_token','workers'))
    if not isinstance(data['caller_token'],str) or len(data['caller_token'])<40: raise ValueError('strong caller token required')
    if not isinstance(data['workers'],dict): raise ValueError('invalid workers')
    tokens = [data['caller_token']]
    for sid,token in data['workers'].items():
        opaque(sid)
        if not isinstance(token,str) or len(token)<40 or token in tokens: raise ValueError('independent worker token required')
        tokens.append(token)
    if any(any(c.isspace() for c in token) for token in tokens): raise ValueError('invalid token')
    return data


def handler(controller,config):
    class Handler(BaseHTTPRequestHandler):
        server_version='ARTEX-Private-Lab/0.2'
        sys_version=''
        def setup(self):
            super().setup(); self.connection.settimeout(30)
        def log_message(self,*args): pass
        def reply(self,status,value):
            raw = json.dumps(value,allow_nan=False).encode()
            self.send_response(status)
            self.send_header('Content-Type','application/json')
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Content-Length',str(len(raw)))
            self.end_headers(); self.wfile.write(raw)
        def authorized(self,sid=None):
            value = self.headers.get('Authorization','')
            if len(value)>1024 or not value.startswith('Bearer '): return False
            supplied=value[7:]
            if sid is None: return hmac.compare_digest(supplied.encode(),config['caller_token'].encode())
            with controller.evidence.lock:
                row=controller.evidence.db.execute('SELECT digest,expires,revoked FROM worker_keys WHERE session=?',(sid,)).fetchone()
                if row:
                    return not row[2] and row[1]>time.time() and hmac.compare_digest(hashlib.sha256(supplied.encode()).hexdigest(),row[0])
            # Legacy fixture-only bootstrap tokens are accepted only when explicitly
            # supplied in private config; production provisioning uses expiring rows.
            expected=config['workers'].get(sid,'')
            return bool(expected) and hmac.compare_digest(supplied.encode(),expected.encode())
        def body(self):
            lengths = self.headers.get_all('Content-Length',[])
            if len(lengths)!=1 or self.headers.get('Transfer-Encoding'): raise ValueError('ambiguous framing')
            length = int(lengths[0])
            if not 0<length<=65536 or self.headers.get_content_type()!='application/json': raise ValueError('invalid message')
            raw = self.rfile.read(length)
            if len(raw)!=length: raise ValueError('short body')
            return json.loads(raw,object_pairs_hook=unique_object,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite JSON')))
        def do_PUT(self):
            try:
                parts = self.path.split('/')
                if self.path=='/v1/samples/upload':
                    if not self.authorized(): return self.reply(401,{'error':'unauthorized'})
                    lengths=self.headers.get_all('Content-Length',[])
                    if len(lengths)!=1 or self.headers.get('Transfer-Encoding'): raise ValueError('invalid upload framing')
                    length=int(lengths[0])
                    if not 0<=length<=controller.samples.max_file: raise ValueError('sample capacity')
                    with controller.upload_lock:
                        import tempfile, shutil
                        if shutil.disk_usage(controller.root).free < length+64*1024**2: raise ValueError('upload disk pressure')
                        incoming=controller.root/'incoming'
                        incoming.mkdir(mode=0o700,exist_ok=True)
                        with tempfile.TemporaryDirectory(dir=incoming) as directory:
                            path=Path(directory)/'payload.bin'
                            with path.open('xb') as target:
                                remaining=length
                                while remaining:
                                    raw=self.rfile.read(min(256*1024,remaining))
                                    if not raw: raise ValueError('incomplete sample upload')
                                    target.write(raw); remaining-=len(raw)
                            result=controller.samples.import_file(Path(directory),'payload.bin')
                    return self.reply(200,result)
                if len(parts)!=6 or parts[1:3]!=['v1','worker'] or parts[4]!='blob':
                    raise ValueError('unknown upload route')
                sid=opaque(parts[3])
                if not self.authorized(sid): return self.reply(401,{'error':'unauthorized'})
                lengths=self.headers.get_all('Content-Length',[])
                if len(lengths)!=1 or self.headers.get('Transfer-Encoding'):
                    raise ValueError('ambiguous upload framing')
                length=int(lengths[0])
                result=controller.evidence.put_blob(sid,parts[5],self.rfile,length,self.headers.get('X-Content-SHA256',''))
                self.reply(200,result)
            except (ValueError,TypeError,KeyError,OSError):
                self.close_connection=True
                self.reply(400,{'error':'evidence upload rejected'})
            except Exception:
                self.close_connection=True
                self.reply(503,{'error':'evidence upload unavailable'})
        def do_POST(self):
            try:
                parts = self.path.split('/')
                worker = len(parts)>=5 and parts[1:3]==['v1','worker']
                sid = opaque(parts[3]) if worker else None
                if not self.authorized(sid): return self.reply(401,{'error':'unauthorized'})
                data = self.body()
                if worker:
                    if len(parts)!=5: raise ValueError('unknown route')
                    action = parts[4]
                    if action=='claim':
                        exact(data,()); result=controller.claim(sid)
                    elif action=='complete':
                        exact(data,('operation_id','state','result'))
                        result=controller.complete(sid,data['operation_id'],data['state'],data['result'])
                    elif action=='event':
                        exact(data,('kind','body')); result=controller.evidence.event(sid,data['kind'],data['body'])
                    elif action=='blob':
                        exact(data,('kind','base64','sha256'))
                        raw=base64.b64decode(data['base64'],validate=True)
                        result=controller.evidence.put_blob(sid,data['kind'],io.BytesIO(raw),len(raw),data['sha256'])
                    else: raise ValueError('unknown worker route')
                elif self.path=='/v1/capabilities':
                    exact(data,()); result={'experimental':True,'unknown_file_execution':False,'profiles':['static','android-fixture'],
                        'transport':'private network required','automatic_dispatch':False,'fixture_worker_provisioning':'trusted operator required','durability':controller.evidence.durability()}
                elif self.path=='/v1/samples/import':
                    exact(data,('relative_path',)); result=controller.samples.import_file(controller.workspace,data['relative_path'])
                elif self.path=='/v1/sessions/create':
                    exact(data,('task_id','profile','sample_id'))
                    if data['sample_id'] is not None: controller.samples.item(data['sample_id'])
                    if data['profile'] not in ('static','android-fixture'): raise ValueError('profile unavailable')
                    if data['profile']=='static' and data['sample_id'] is None: raise ValueError('static sample required')
                    if data['profile']=='android-fixture' and data['sample_id'] is not None:
                        raise ValueError('fixture profile cannot accept submitted files')
                    result=controller.evidence.create(**data)
                elif self.path=='/v1/sessions/list':
                    exact(data,('task_id',)); result={'sessions':controller.evidence.list_sessions(data['task_id'])}
                elif len(parts)==5 and parts[1:3]==['v1','sessions']:
                    sid=opaque(parts[3]); action=parts[4]
                    if action=='status': exact(data,()); result=controller.evidence.session(sid)
                    elif action=='events': exact(data,('after',)); result=controller.evidence.events(sid,data['after'])
                    elif action=='transition':
                        exact(data,('state','revision')); result=controller.evidence.transition(sid,data['state'],data['revision'])
                    elif action=='submit':
                        exact(data,('operation_id','method','params')); result=controller.submit(sid,**data)
                    elif action=='batch':
                        exact(data,('batch_id','steps')); result=controller.batch(sid,**data)
                    elif action=='operation':
                        exact(data,('operation_id',)); result=controller.operation(sid,data['operation_id'])
                    elif action=='evidence':
                        exact(data,('blob_id','offset'))
                        metadata,path=controller.evidence.blob(sid,data['blob_id'])
                        offset=data['offset']
                        if type(offset) is not int or not 0<=offset<=metadata['length']: raise ValueError('invalid offset')
                        with path.open('rb') as source: source.seek(offset); raw=source.read(256*1024)
                        result={**metadata,'offset':offset,'base64':base64.b64encode(raw).decode(),'untrusted':True}
                    else: raise ValueError('unknown route')
                else: raise ValueError('unknown route')
                self.reply(200,result)
            except (ValueError,TypeError,KeyError,OSError,RecursionError):
                self.reply(400,{'error':'operation rejected; inspect private service status'})
            except Exception:
                self.reply(503,{'error':'controller unavailable'})
    return Handler


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config',required=True)
    parser.add_argument('--state-dir',required=True)
    parser.add_argument('--workspace',required=True)
    parser.add_argument('--bind',default='127.0.0.1')
    parser.add_argument('--port',type=int,default=8793)
    args=parser.parse_args(); os.umask(0o077)
    import fcntl
    root=Path(args.state_dir)
    if not root.is_absolute() or any(p.is_symlink() for p in (root,*root.parents)): raise ValueError('invalid state root')
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    lock=os.open(root/'.controller-lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    controller=Controller(args.state_dir,args.workspace)
    server=BoundedServer((args.bind,args.port),handler(controller,read_config(args.config)))
    stop=threading.Event()
    def supervise():
        while not stop.wait(15):
            try: controller.reconcile()
            except Exception: pass  # Never emit private state or replay an action.
    thread=threading.Thread(target=supervise,daemon=True); thread.start()
    try: server.serve_forever()
    finally:
        stop.set(); server.server_close(); thread.join(timeout=20)
        controller.evidence.db.close(); os.close(lock)

if __name__=='__main__': main()
