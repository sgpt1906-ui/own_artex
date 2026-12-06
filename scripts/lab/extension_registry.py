#!/usr/bin/env python3
"""Private versioned declarative tools and skills, never executable plugins.

Recipes can compose existing admitted fixed actions, not add shell, hosts, files,
credentials or execution profiles. Markdown is untrusted skill text. Both are
stored in the evidence journal so existing encrypted checkpoints include them.
"""
import hashlib
import json
import re
import time
import uuid

from evidence_store import encoded
from quarantine import opaque

FIXTURE_ACTIONS=frozenset(('fixture.prepare','fixture.launch','fixture.observe',
    'fixture.advance','fixture.screen','fixture.logs','fixture.reset','fixture.stop'))
NAME=re.compile(r'[a-z][a-z0-9_-]{2,63}')


def validate(kind,body):
    if kind=='recipe':
        if not isinstance(body,dict) or set(body)!={'description','profile','steps'}:
            raise ValueError('invalid declarative recipe')
        if body['profile'] not in ('android-fixture','static','android-offline','android-network','windows-host'): raise ValueError('unsupported recipe execution profile')
        description=body['description'];steps=body['steps']
        if body['profile']=='android-fixture':actions=FIXTURE_ACTIONS
        elif body['profile']=='static':actions=frozenset(('static.pefile','static.lief','static.yara','static.disassemble'))
        else:
            actions=frozenset(('dynamic.prepare','dynamic.launch','dynamic.observe','dynamic.screen','dynamic.logs','dynamic.stop'))
            if body['profile']=='windows-host':actions=actions|{'dynamic.files'}
        if not isinstance(description,str) or not 1<=len(description)<=2048: raise ValueError('invalid recipe description')
        if not isinstance(steps,list) or not 1<=len(steps)<=32 or any(not isinstance(step,str) or step not in actions for step in steps):
            raise ValueError('recipe cannot introduce capabilities')
        if any(step in ('fixture.stop','dynamic.stop') for step in steps[:-1]): raise ValueError('stop must be the final recipe action')
    elif kind=='skill':
        if not isinstance(body,dict) or set(body)!={'description','markdown'}: raise ValueError('invalid skill')
        if not isinstance(body['description'],str) or not 1<=len(body['description'])<=2048:
            raise ValueError('invalid skill description')
        if not isinstance(body['markdown'],str) or not 1<=len(body['markdown'].encode())<=64*1024:
            raise ValueError('invalid skill length')
    else: raise ValueError('unsupported private extension kind')
    encoded(body)
    return body


class Registry:
    def __init__(self,store):
        self.store=store
        with store.lock,store.db:
            store.db.executescript('''
CREATE TABLE IF NOT EXISTS extension_versions(
 name TEXT NOT NULL, revision INTEGER NOT NULL, kind TEXT NOT NULL, session TEXT NOT NULL,
 body TEXT NOT NULL, sha256 TEXT NOT NULL, created INTEGER NOT NULL,
 PRIMARY KEY(name,revision));
CREATE TABLE IF NOT EXISTS extension_heads(
 name TEXT PRIMARY KEY, revision INTEGER NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
''')

    def put(self,sid,name,kind,body,expected_revision):
        opaque(sid)
        if not isinstance(name,str) or not NAME.fullmatch(name): raise ValueError('invalid private extension name')
        if type(expected_revision) is not int or expected_revision<0: raise ValueError('revision required')
        validate(kind,body); raw=encoded(body).decode(); digest=hashlib.sha256(raw.encode()).hexdigest()
        store=self.store
        with store.lock,store.db:
            store.session(sid)
            head=store.db.execute('SELECT revision,disabled FROM extension_heads WHERE name=?',(name,)).fetchone()
            actual=head[0] if head else 0
            if actual!=expected_revision: raise ValueError('private extension revision conflict')
            if head and head[1]: raise ValueError('disabled private extension cannot be replaced by caller')
            previous=store.db.execute('SELECT kind FROM extension_versions WHERE name=? LIMIT 1',(name,)).fetchone()
            if previous and previous[0]!=kind: raise ValueError('private extension kind is immutable')
            store._capacity(len(raw.encode())+8192)
            revision=actual+1
            store.db.execute('INSERT INTO extension_versions VALUES (?,?,?,?,?,?,?)',
                             (name,revision,kind,sid,raw,digest,int(time.time())))
            store.db.execute('INSERT OR REPLACE INTO extension_heads VALUES (?,?,0)',(name,revision))
            store._event(sid,'extension.versioned',{'name':name,'kind':kind,'revision':revision,'sha256':digest})
        return {'name':name,'kind':kind,'revision':revision,'sha256':digest,'executable_plugin':False}

    def get(self,name,revision=None):
        if not isinstance(name,str) or not NAME.fullmatch(name): raise ValueError('invalid private extension name')
        with self.store.lock:
            head=self.store.db.execute('SELECT revision,disabled FROM extension_heads WHERE name=?',(name,)).fetchone()
            if not head or head[1]: raise ValueError('private extension unavailable')
            if revision is None: revision=head[0]
            if type(revision) is not int or revision<1: raise ValueError('invalid private revision')
            row=self.store.db.execute('SELECT kind,body,sha256,created FROM extension_versions WHERE name=? AND revision=?',(name,revision)).fetchone()
            if not row: raise ValueError('private extension revision unavailable')
            body=json.loads(row[1]);validate(row[0],body)
            if hashlib.sha256(encoded(body)).hexdigest()!=row[2]: raise ValueError('private extension integrity error')
            return {'name':name,'revision':revision,'kind':row[0],'body':body,'sha256':row[2],
                    'created_at':row[3],'untrusted_content':True,'executable_plugin':False}

    def catalog(self,after='',limit=50):
        if not isinstance(after,str) or (after and not NAME.fullmatch(after)) or type(limit) is not int or not 1<=limit<=100:
            raise ValueError('invalid extension catalog cursor')
        with self.store.lock:
            rows=self.store.db.execute('''SELECT h.name,h.revision,v.kind,v.sha256 FROM extension_heads h
 JOIN extension_versions v ON v.name=h.name AND v.revision=h.revision
 WHERE h.disabled=0 AND h.name>? ORDER BY h.name LIMIT ?''',(after,limit+1)).fetchall()
        selected=rows[:limit]
        return {'extensions':[{'name':r[0],'revision':r[1],'kind':r[2],'sha256':r[3]} for r in selected],
                'has_more':len(rows)>limit,'next_after':selected[-1][0] if selected else after}

    def invoke(self,controller,sid,name,revision,batch_id):
        opaque(batch_id)
        if type(revision) is not int or revision<1:raise ValueError('exact immutable recipe revision required')
        extension=self.get(name,revision)
        if extension['kind']!='recipe': raise ValueError('skill text is not executable')
        # Check identity before allowing even an idempotent batch submission.
        # The batch remains the authoritative no-replay record after a crash
        # between queue commit and recording descriptive invocation metadata.
        with self.store.lock:
            with self.store.db:
                self.store.db.execute('''CREATE TABLE IF NOT EXISTS extension_invocations(
 batch TEXT PRIMARY KEY, session TEXT NOT NULL, name TEXT NOT NULL, revision INTEGER NOT NULL)''')
            previous=self.store.db.execute('SELECT session,name,revision FROM extension_invocations WHERE batch=?',(batch_id,)).fetchone()
            if previous and previous!=(sid,name,revision): raise ValueError('recipe invocation identity conflict')
            if extension['body']['profile']!='static':
                if self.store.session(sid)['profile']!=extension['body']['profile']:raise ValueError('recipe profile must match exact target session')
                result=controller.batch(sid,batch_id,extension['body']['steps'])
            else:
                session=self.store.session(sid)
                if session['profile']!='static':raise ValueError('static recipe requires a static session')
                jobs=[]
                for index,step in enumerate(extension['body']['steps']):
                    identity=str(uuid.UUID(bytes=hashlib.sha256((batch_id+':static:'+str(index)).encode()).digest()[:16],version=4))
                    jobs.append(controller.tool_jobs.enqueue(sid,identity,step.split('.',1)[1]))
                result={'batch_id':batch_id,'jobs':jobs,'atomic':False,'retry_safe_identities':True,
                        'worker_ready_implied':False,'sample_execution':False}

            if not previous:
                with self.store.db:
                    self.store.db.execute('INSERT INTO extension_invocations VALUES (?,?,?,?)',(batch_id,sid,name,revision))
                    self.store._event(sid,'extension.invoked',{'name':name,'revision':revision,'batch_id':batch_id,'sha256':extension['sha256']})
        return {**result,'extension':{'name':name,'revision':revision,'sha256':extension['sha256']}}
