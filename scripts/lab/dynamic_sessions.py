"""Explicitly admitted submitted-file sessions and session-scoped worker API.

No allocation authority or infrastructure secrets live here. Fixed actions only;
Windows host mode is explicitly unisolated, never presented as a VM or sandbox.
Configuration enables request admission, not readiness or containment attestation.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import time

from evidence_store import encoded
from quarantine import opaque

PROFILES = frozenset(('android-offline', 'android-network', 'windows-host'))
ACTIONS = {
    'dynamic.prepare': set(), 'dynamic.launch': set(), 'dynamic.observe': set(),
    'dynamic.screen': set(), 'dynamic.logs': set(), 'dynamic.stop': set(),
    'dynamic.tap': {'x', 'y'}, 'dynamic.text': {'text'}, 'dynamic.key': {'key'},
    'dynamic.files': set(), 'dynamic.file': {'relative_path'},
}
TERMINAL = frozenset(('finished', 'failed', 'cancelled', 'lost'))


def worker_token(master, sid, profile):
    opaque(sid)
    if profile not in PROFILES or not isinstance(master, str) or not 48<=len(master)<=256 or any(c.isspace() for c in master):
        raise ValueError('independent dynamic worker master required')
    raw = hmac.new(master.encode(), ('artex-dynamic-v1:' + profile + ':' + sid).encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw).decode().rstrip('=')


def arguments(method, params, profile):
    if method not in ACTIONS or not isinstance(params, dict) or set(params) != ACTIONS[method]:
        raise ValueError('fixed dynamic action and exact arguments required')
    if profile not in PROFILES:
        raise ValueError('dynamic profile unavailable')
    if profile in ('android-offline','android-network') and method in ('dynamic.files', 'dynamic.file'):
        raise ValueError('Android arbitrary file export is not enabled')
    if method == 'dynamic.tap' and any(type(params[k]) is not int or not (0 if profile in ('android-offline','android-network') else -10000) <= params[k] <= 10000 for k in ('x', 'y')):
        raise ValueError('bounded integer coordinates required')
    if method == 'dynamic.text' and (not isinstance(params['text'], str) or len(params['text'].encode()) > 4096 or '\x00' in params['text']):
        raise ValueError('bounded literal text required')
    if method == 'dynamic.key' and params['key'] not in ('ENTER','TAB','BACK','HOME','ESC','SPACE','UP','DOWN','LEFT','RIGHT','BACKSPACE'):
        raise ValueError('fixed navigation key required')
    if method=='dynamic.key':
        allowed=('ENTER','TAB','BACK','HOME','UP','DOWN','LEFT','RIGHT','BACKSPACE') if profile in ('android-offline','android-network') else ('ENTER','TAB','ESC','SPACE','UP','DOWN','LEFT','RIGHT','BACKSPACE')
        if params['key'] not in allowed:raise ValueError('navigation key unavailable for selected platform')
    if method == 'dynamic.file':
        path = params['relative_path']
        if (not isinstance(path, str) or not 1 <= len(path) <= 1024 or ':' in path
                or path.startswith(('/', '\\')) or any(p in ('', '.', '..') for p in path.replace('\\', '/').split('/'))):
            raise ValueError('relative sample-workspace file required')
    encoded(params)


class DynamicSessions:
    def __init__(self, controller):
        self.controller = controller
        self.store = controller.evidence
        self.enabled_profiles = frozenset()
        self.source_sha = None
        self.operator_policy = 'strict-reviewed'
        with self.store.lock, self.store.db:
            self.store.db.execute('''CREATE TABLE IF NOT EXISTS dynamic_worker_keys(
 session TEXT PRIMARY KEY,profile TEXT NOT NULL,digest TEXT NOT NULL,expires INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0)''')

    def configure(self, path):
        path = Path(path)
        if not path.is_absolute() or any(p.is_symlink() for p in (path, *path.parents)):
            raise ValueError('fixed private dynamic admission policy required')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            info = os.fstat(source.fileno())
            import stat
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise ValueError('private owned dynamic policy required')
            raw = source.read(8193)
        if len(raw) > 8192:
            raise ValueError('dynamic policy capacity')
        value = json.loads(raw)
        if (not isinstance(value, dict) or set(value) not in ({'version','source_sha','reviewed_source_sha','profiles','windows_host_risk_accepted'}, {'version','source_sha','reviewed_source_sha','profiles','windows_host_risk_accepted','operator_policy'})
                or value['version'] != 1 or not isinstance(value['source_sha'], str)
                or len(value['source_sha']) != 40 or any(c not in '0123456789abcdef' for c in value['source_sha'])
                or value['reviewed_source_sha'] != value['source_sha']
                or not isinstance(value['profiles'], list) or not value['profiles']
                or len(set(value['profiles'])) != len(value['profiles'])
                or any(p not in PROFILES for p in value['profiles'])
                or type(value['windows_host_risk_accepted']) is not bool):
            raise ValueError('exact reviewed dynamic policy required')
        if 'windows-host' in value['profiles'] and value['windows_host_risk_accepted'] is not True:
            raise ValueError('direct Windows host risk acceptance required')
        if value.get('operator_policy','strict-reviewed') not in ('strict-reviewed','disposable-performance'):raise ValueError('fixed operator policy required')
        self.operator_policy=value.get('operator_policy','strict-reviewed')
        self.enabled_profiles = frozenset(value['profiles'])
        self.source_sha = value['source_sha']

    def available(self, profile):
        return profile in self.enabled_profiles

    def capabilities(self):
        result={}
        for profile in sorted(PROFILES):
            methods=[method for method in ACTIONS if profile=='windows-host' or method not in ('dynamic.files','dynamic.file')]
            result[profile]={
                'admitted':self.available(profile),'admission_is_readiness':False,
                'execution_boundary':'direct unisolated ordinary-user Windows host' if profile=='windows-host' else ('network-enabled Android emulator on disposable host' if profile=='android-network' else 'offline Android emulator namespace; per-run boundary proof required'),
                'containment_verified':False,'independent_evidence_integrity_verified':False,
                'network':'host/provider controls apply; unrestricted access not promised' if profile=='windows-host' else ('host network; GitHub/provider controls still apply; no arbitrary reachability promise' if profile=='android-network' else 'offline; network-dependent behavior unexamined'),
                'fixed_methods':{method:sorted(ACTIONS[method]) for method in methods},
                'navigation_keys':['ENTER','TAB','ESC','SPACE','UP','DOWN','LEFT','RIGHT','BACKSPACE'] if profile=='windows-host' else ['ENTER','TAB','BACK','HOME','UP','DOWN','LEFT','RIGHT','BACKSPACE'],
                'input_text_max_utf8_bytes':4096,'input_coordinates_require_current_observation':True,
                'plans_include_same_sample_static_prerequisite':True,'manual_actions_imply_static_prerequisite':False,
                'automatic_file_export':{'max_files':8,'max_file_bytes':4*1024**2,'max_total_bytes':16*1024**2,'scope':'sample workspace only','complete':False} if profile=='windows-host' else None,
                'new_operation_id_after_uncertain_action_allowed':False,
                'host_shell_or_infrastructure_tools':False}
        return result

    def submit(self, sid, operation_id, method, params):
        opaque(sid); opaque(operation_id)
        store = self.store
        with store.lock, store.db:
            store.db.execute('BEGIN IMMEDIATE')
            session = store.session(sid)
            arguments(method, params, session['profile'])
            digest = hashlib.sha256(encoded({'method': method, 'params': params})).hexdigest()
            previous = store.db.execute('SELECT session,digest FROM operations WHERE id=?', (operation_id,)).fetchone()
            if previous:
                if previous != (sid, digest):
                    raise ValueError('dynamic operation identity conflict')
                return self.controller.operation(sid, operation_id)
            if not self.available(session['profile']) or session['state'] not in ('requested','starting','ready','active'):
                raise ValueError('dynamic admission disabled or session not accepting work')
            store._capacity(len(encoded(params)) + 8192)
            now = int(time.time())
            store.db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)',
                             (operation_id,sid,digest,method,encoded(params).decode(),'queued',None,now,now))
            store._event(sid,'operation.queued',{'operation_id':operation_id,'method':method,'profile':session['profile']})
        return self.controller.operation(sid, operation_id)

    def batch(self, sid, batch_id, steps):
        import uuid
        opaque(batch_id)
        if (not isinstance(steps,list) or not 1<=len(steps)<=32
                or any(method not in ACTIONS or ACTIONS[method] for method in steps)
                or 'dynamic.stop' in steps[:-1]):
            raise ValueError('fixed no-argument dynamic macro required')
        digest=hashlib.sha256(encoded(steps)).hexdigest();store=self.store
        with store.lock,store.db:
            store.db.execute('BEGIN IMMEDIATE')
            session=store.session(sid)
            previous=store.db.execute('SELECT session,digest,operations FROM batches WHERE id=?',(batch_id,)).fetchone()
            if previous:
                if previous[:2]!=(sid,digest):raise ValueError('dynamic macro identity conflict')
                return {'batch_id':batch_id,'operation_ids':json.loads(previous[2]),'existing':True,'queued':False}
            if not self.available(session['profile']) or session['state'] not in ('requested','starting','ready','active'):
                raise ValueError('dynamic session not accepting macro')
            for method in steps:arguments(method,{},session['profile'])
            store._capacity(len(steps)*8192);operations=[];now=int(time.time())
            for index,method in enumerate(steps):
                identity=str(uuid.UUID(bytes=hashlib.sha256((batch_id+':'+str(index)).encode()).digest()[:16],version=4))
                action_digest=hashlib.sha256(encoded({'method':method,'params':{}})).hexdigest()
                store.db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)',
                    (identity,sid,action_digest,method,'{}','queued',None,now,now))
                operations.append(identity)
            store.db.execute('INSERT INTO batches VALUES (?,?,?,?)',(batch_id,sid,digest,json.dumps(operations)))
            store._event(sid,'batch.queued',{'batch_id':batch_id,'operation_ids':operations,'steps':steps})
        return {'batch_id':batch_id,'operation_ids':operations,'existing':False,'queued':True}

    def authorize(self, sid, authorization):
        if not isinstance(authorization, str) or not authorization.startswith('Bearer ') or len(authorization) > 1024:
            return False
        digest = hashlib.sha256(authorization[7:].encode()).hexdigest()
        with self.store.lock:
            row = self.store.db.execute('SELECT profile,digest,expires,revoked FROM dynamic_worker_keys WHERE session=?',(sid,)).fetchone()
        return bool(row and self.available(row[0]) and not row[3] and row[2] > time.time() and hmac.compare_digest(row[1],digest))

    def describe(self, sid):
        session = self.store.session(sid)
        if not self.available(session['profile']) or session['state'] in TERMINAL:
            return {'stop':True,'state':session['state']}
        sample,_ = self.controller.samples.item(session['sample_id'])
        return {'stop':False,'session_id':sid,'profile':session['profile'],
                'source_sha':self.source_sha,'sample':{k:sample[k] for k in ('sample_id','length','sha256')},
                'containment_verified':False,'windows_host_isolation':False}

    def read(self, sid, offset):
        described = self.describe(sid)
        if described['stop']:
            raise ValueError('dynamic ingress stopped')
        metadata,path = self.controller.samples.item(described['sample']['sample_id'])
        if type(offset) is not int or not 0 <= offset <= metadata['length']:
            raise ValueError('bounded sample cursor required')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as source:
            source.seek(offset); raw = source.read(256 * 1024)
        return {'offset':offset,'length':metadata['length'],'sha256':metadata['sha256'],
                'base64':base64.b64encode(raw).decode()}

    def heartbeat(self, sid):
        session = self.store.session(sid)
        if session['state'] in TERMINAL or not self.available(session['profile']):
            return {'stop':True}
        with self.store.lock,self.store.db:
            self.store._event(sid,'heartbeat',{'profile':session['profile'],'worker_assertion':True})
        return {'stop':False}

    def complete(self, sid, operation_id, state, result):
        if state not in ('succeeded','failed','ambiguous') or not isinstance(result,dict):
            raise ValueError('fixed dynamic outcome required')
        raw = encoded(result).decode()
        store = self.store
        with store.lock,store.db:
            session = store.session(sid)
            if session['profile'] not in PROFILES:
                raise ValueError('dynamic session required')
            previous = self.controller.operation(sid,operation_id)
            if previous['state'] in ('succeeded','failed','ambiguous'):
                if previous['state'] != state or encoded(previous['result']).decode() != raw:
                    raise ValueError('immutable dynamic completion conflict')
                return previous
            if previous['state'] != 'running':
                raise ValueError('claimed operation required')
            artifacts = result.get('evidence',[])
            if not isinstance(artifacts,list) or len(artifacts)>16:
                raise ValueError('bounded indexed evidence required')
            for artifact in artifacts:
                if not isinstance(artifact,dict):raise ValueError('indexed evidence metadata required')
                actual,_ = store.blob(sid,opaque(artifact['blob_id']))
                if any(artifact.get(k)!=actual[k] for k in ('kind','length','sha256')):
                    raise ValueError('dynamic evidence identity mismatch')
            store._capacity(len(raw.encode())+8192+len(artifacts)*2048)
            store.db.execute('UPDATE operations SET state=?,result=?,updated=? WHERE id=? AND session=?',
                             (state,raw,int(time.time()),operation_id,sid))
            store._event(sid,'operation.completed',{'operation_id':operation_id,'state':state,'worker_assertion':True})
            for artifact in artifacts:
                store._event(sid,'observation',{'operation_id':operation_id,'evidence':artifact})
            if state!='succeeded':
                store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(int(time.time()),sid))
            if session['state'] not in TERMINAL:
                desired = ('lost' if state=='ambiguous' else 'failed') if state!='succeeded' else {
                    'dynamic.prepare':'ready','dynamic.launch':'active','dynamic.stop':'draining'}.get(previous['method'])
                from evidence_store import STATES
                if desired and desired in STATES[session['state']]:
                    session = store.transition(sid,desired,session['revision'])
                    if desired=='draining':store.transition(sid,'finished',session['revision'])
        return self.controller.operation(sid,operation_id)

    def reconcile(self, stale_seconds=180):
        now=int(time.time()); store=self.store
        with store.lock,store.db:
            rows=store.db.execute("SELECT id,updated FROM sessions WHERE profile IN ('android-offline','android-network','windows-host') AND state IN ('starting','ready','active')").fetchall()
            for sid,updated in rows:
                heartbeat=store.db.execute("SELECT max(created) FROM events WHERE session=? AND kind='heartbeat'",(sid,)).fetchone()[0]
                if now-max(updated,heartbeat or updated)<=stale_seconds:continue
                store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE session=? AND state='running'",(now,sid))
                store.db.execute("UPDATE sessions SET state='lost',revision=revision+1,updated=? WHERE id=?",(now,sid))
                store.db.execute('UPDATE dynamic_worker_keys SET revoked=1 WHERE session=?',(sid,))
                store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE session=? AND state='queued'",(now,sid))
                store._event(sid,'evidence.risk',{'message':'Dynamic worker heartbeat lost; no action replay or cleanup attestation'})
