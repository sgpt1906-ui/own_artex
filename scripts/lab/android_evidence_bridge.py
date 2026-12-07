"""Trusted-host bridge from the offline APK runtime to the private journal.

Not an agent shell or execution-profile activation. The operator must supply an
already provisioned IsolatedAndroid and a trusted-created android-offline
session. No GitHub, Drive, provider or tailnet credentials enter the runtime.
A journal reservation precedes every pipe call. A restart never replays a
running/ambiguous action. Namespace cleanup remains the supervisor's duty.
"""
import hashlib
import io
import json
import time

from android_isolated_client import AndroidObservationUnavailable, AndroidOutcomeAmbiguous
from android_isolated_runtime import METHODS
from evidence_store import encoded
from quarantine import opaque

KINDS = frozenset(('screenshot', 'log', 'ui-tree', 'file'))


class AndroidEvidenceBridge:
    def __init__(self, store, session_id, runtime):
        self.store = store
        self.sid = opaque(session_id)
        self.runtime = runtime
        session = store.session(self.sid)
        if session['profile'] != 'android-offline' or not session['sample_id']:
            raise ValueError('trusted submitted-APK session required')

    def _result(self, identity):
        row = self.store.db.execute(
            'SELECT state,result FROM operations WHERE id=? AND session=?',
            (identity, self.sid),
        ).fetchone()
        return {'operation_id': identity, 'state': row[0],
                'result': json.loads(row[1]) if row[1] else None}

    def _artifact(self, metadata):
        if (not isinstance(metadata, dict) or metadata.get('kind') not in KINDS
                or type(metadata.get('length')) is not int
                or not 0 <= metadata['length'] <= self.store.max_blob
                or not isinstance(metadata.get('sha256'), str)
                or len(metadata['sha256']) != 64):
            raise ValueError('bounded runtime artifact required')
        file_id = opaque(metadata['file_id'])
        raw = self.runtime.download(file_id, maximum=self.store.max_blob)
        if len(raw) != metadata['length'] or hashlib.sha256(raw).hexdigest() != metadata['sha256']:
            raise ValueError('runtime artifact identity mismatch')
        if metadata['kind'] == 'screenshot' and not raw.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ValueError('runtime screenshot is not PNG')
        return self.store.put_blob(self.sid, metadata['kind'], io.BytesIO(raw), len(raw), metadata['sha256'])

    def execute(self, operation_id, method, params):
        identity = opaque(operation_id)
        # Evidence transport is internal; callers use the indexed evidence API.
        if method not in METHODS - {'android.evidence'} or not isinstance(params, dict):
            raise ValueError('fixed Android action required')
        request = encoded({'method': method, 'params': params})
        digest = hashlib.sha256(request).hexdigest()
        store = self.store
        with store.lock, store.db:
            store.db.execute('BEGIN IMMEDIATE')
            previous = store.db.execute('SELECT session,digest FROM operations WHERE id=?', (identity,)).fetchone()
            if previous:
                if previous != (self.sid, digest):
                    raise ValueError('Android operation identity conflict')
                # Return the recorded state; never resend a pipe command based
                # on a lost acknowledgement, even under the same operation ID.
                return self._result(identity)
            session = store.session(self.sid)
            if session['state'] not in ('starting', 'ready', 'active'):
                raise ValueError('Android session not accepting actions')
            store._capacity(len(request) + 8192)
            now = int(time.time())
            store.db.execute('INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)',
                             (identity, self.sid, digest, method, encoded(params).decode(),
                              'running', None, now, now))
            store._event(self.sid, 'operation.running', {'operation_id': identity, 'method': method,
                                                        'profile': 'android-offline'})
        state = 'ambiguous'
        result = {'error_category': 'runtime_exchange_unavailable', 'automatic_replay': False}
        try:
            observation = self.runtime.call(method, params, identity)
            # Index evidence before publishing a successful action. Sample UI
            # data is kept in a blob; bounded summary avoids overlarge events.
            artifacts = []
            if isinstance(observation.get('evidence'), dict):
                artifacts.append(self._artifact(observation['evidence']))
            if 'file_id' in observation:
                artifacts.append(self._artifact(observation))
            safe = {key: value for key, value in observation.items()
                    if key not in ('evidence', 'elements', 'file_id', 'base64')}
            if 'elements' in observation:
                safe['ui_element_count'] = len(observation['elements'])
            result = {'observation': safe, 'evidence': artifacts, 'untrusted': True,
                      'containment_verified': False, 'automatic_replay': False}
            encoded(result)
            state = 'succeeded'
        except AndroidObservationUnavailable:
            state = 'failed'
            result = {'error_category': 'read_observation_unavailable', 'automatic_replay': False}
        except AndroidOutcomeAmbiguous:
            pass
        except Exception:
            # Even a valid action reply followed by an indexing failure must
            # not result in repeating installation, input, launch or stop.
            pass
        with store.lock, store.db:
            store.db.execute('UPDATE operations SET state=?,result=?,updated=? WHERE id=? AND session=? AND state=?',
                             (state, encoded(result).decode(), int(time.time()), identity, self.sid, 'running'))
            store._event(self.sid, 'operation.completed', {'operation_id': identity, 'state': state,
                                                          'automatic_replay': False})
            for blob in result.get('evidence', []):
                store._event(self.sid, 'evidence.indexed', {'operation_id': identity, 'evidence': blob})
            if state == 'ambiguous':
                session = store.session(self.sid)
                if session['state'] in ('starting', 'ready', 'active'):
                    store.db.execute("UPDATE sessions SET state='lost',revision=revision+1,updated=? WHERE id=?",
                                     (int(time.time()), self.sid))
                    store._event(self.sid, 'evidence.risk', {'message': 'Runtime exchange ambiguous; no action replay or cleanup proof'})
            return self._result(identity)
