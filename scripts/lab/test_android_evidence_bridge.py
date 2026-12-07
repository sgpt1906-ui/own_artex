"""Journal bridge contracts. Authored in build phase; no emulator required."""
import hashlib
from pathlib import Path
import tempfile
import unittest
import uuid

from android_evidence_bridge import AndroidEvidenceBridge
from android_isolated_client import AndroidObservationUnavailable, AndroidOutcomeAmbiguous
from evidence_store import EvidenceStore


def uid():
    return str(uuid.uuid4())


class Runtime:
    def __init__(self):
        self.calls = []
        self.raw = b'\x89PNG\r\n\x1a\nowned synthetic bytes'
        self.file_id = uid()
        self.failure = None

    def call(self, method, params, identity):
        self.calls.append((method, params, identity))
        if self.failure:
            raise self.failure
        if method == 'android.screen':
            return {'file_id': self.file_id, 'kind': 'screenshot', 'length': len(self.raw),
                    'sha256': hashlib.sha256(self.raw).hexdigest()}
        return {'input_sent': True, 'outcome_requires_observation': True}

    def download(self, file_id, maximum):
        if file_id != self.file_id or len(self.raw) > maximum:
            raise ValueError('fake runtime artifact rejected')
        return self.raw


class AndroidBridge(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.store = EvidenceStore(Path(self.temporary.name) / 'evidence')
        session = self.store.create(uid(), 'android-offline', uid())
        self.sid = session['session_id']
        self.store.transition(self.sid, 'starting', session['revision'])
        self.runtime = Runtime()
        self.bridge = AndroidEvidenceBridge(self.store, self.sid, self.runtime)

    def tearDown(self):
        self.store.db.close()
        self.temporary.cleanup()

    def test_same_identity_returns_journal_without_repeating_action(self):
        identity = uid()
        first = self.bridge.execute(identity, 'android.launch', {})
        second = self.bridge.execute(identity, 'android.launch', {})
        self.assertEqual(first, second)
        self.assertEqual(first['state'], 'succeeded')
        self.assertEqual(len(self.runtime.calls), 1)
        with self.assertRaises(ValueError):
            self.bridge.execute(identity, 'android.force_stop', {})

    def test_evidence_is_hash_bound_and_indexed_in_same_session(self):
        result = self.bridge.execute(uid(), 'android.screen', {})
        self.assertEqual(result['state'], 'succeeded')
        artifact = result['result']['evidence'][0]
        metadata, path = self.store.blob(self.sid, artifact['blob_id'])
        self.assertEqual(path.read_bytes(), self.runtime.raw)
        self.assertEqual(metadata['sha256'], hashlib.sha256(self.runtime.raw).hexdigest())
        self.assertFalse(result['result']['containment_verified'])

    def test_lost_side_effect_exchange_is_ambiguous_and_not_replayed(self):
        self.runtime.failure = AndroidOutcomeAmbiguous()
        identity = uid()
        first = self.bridge.execute(identity, 'android.launch', {})
        self.assertEqual(first['state'], 'ambiguous')
        self.assertEqual(self.store.session(self.sid)['state'], 'lost')
        self.assertEqual(self.bridge.execute(identity, 'android.launch', {}), first)
        self.assertEqual(len(self.runtime.calls), 1)

    def test_complete_read_rejection_does_not_claim_success_or_lose_session(self):
        self.runtime.failure = AndroidObservationUnavailable()
        result = self.bridge.execute(uid(), 'android.observe', {})
        self.assertEqual(result['state'], 'failed')
        self.assertEqual(self.store.session(self.sid)['state'], 'starting')

    def test_in_flight_crash_record_is_never_resent(self):
        identity = uid()
        self.runtime.failure = AndroidOutcomeAmbiguous()
        result = self.bridge.execute(identity, 'android.launch', {})
        with self.store.db:
            self.store.db.execute("UPDATE operations SET state='running',result=NULL WHERE id=?", (identity,))
        self.runtime.failure = None
        recovered = self.bridge.execute(identity, 'android.launch', {})
        self.assertEqual(recovered['state'], 'running')
        self.assertEqual(len(self.runtime.calls), 1)
        self.assertEqual(result['state'], 'ambiguous')

    def test_cancelled_session_rejects_new_runtime_action(self):
        session = self.store.session(self.sid)
        self.store.transition(self.sid, 'cancelled', session['revision'])
        with self.assertRaises(ValueError):
            self.bridge.execute(uid(), 'android.launch', {})
        self.assertEqual(self.runtime.calls, [])

    def test_raw_evidence_transport_is_not_an_action(self):
        with self.assertRaises(ValueError):
            self.bridge.execute(uid(), 'android.evidence', {})
        self.assertEqual(self.runtime.calls, [])


if __name__ == '__main__':
    unittest.main()
