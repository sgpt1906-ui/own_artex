"""Assessment contract coverage, authored during build; execution is separate."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import uuid

from session_controller import Controller
from static_assessment import assessment, identity, POLICY


def uid():
    return str(uuid.uuid4())


class StaticAssessment(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.workspace = self.root / 'workspace'
        self.workspace.mkdir()
        (self.workspace / 'selected').write_bytes(b'owned synthetic input, not an executable')
        self.controller = Controller(self.root / 'state', self.workspace)
        self.store = self.controller.evidence
        self.sample = self.controller.samples.import_file(self.workspace, 'selected')
        self.plan = self.controller.plans.create(uid(), 'static', self.sample['sample_id'])
        self.sid = self.plan['session_id']

    def tearDown(self):
        self.store.db.close()
        self.temporary.cleanup()

    def base(self, content=None, overrides=None):
        value = {'tool': 'artex-bounded-triage', 'sha256': self.sample['sha256'],
                 'length': self.sample['length'], 'scope': {'sample_execution': False},
                 'content': content or {'header_kind': 'other'}}
        value.update(overrides or {})
        raw = json.dumps(value, sort_keys=True).encode()
        blob = self.store.put_blob(self.sid, 'report', io.BytesIO(raw), len(raw), hashlib.sha256(raw).hexdigest())
        self.store.event(self.sid, 'report', {'evidence': blob})
        return blob

    def finished_base(self):
        with self.store.db:
            self.store.db.execute("UPDATE sessions SET state='finished' WHERE id=?", (self.sid,))

    def test_indicators_are_linked_and_repeated_assessment_is_stable(self):
        blob = self.base({'header_kind': 'PE_candidate',
                          'pe_details': {'sections': [{'writable': True, 'executable': True}]},
                          'literal_indicators': {'literal_urls': ['https://example.invalid/untrusted']}})
        first = assessment(self.controller, self.plan)
        second = assessment(self.controller, self.plan)
        self.assertEqual(first, second)
        self.assertFalse(first['sample_execution'])
        findings = self.controller.findings.catalog(self.sid)['findings']
        self.assertEqual(len(findings), 4)
        self.assertTrue(all(item['body']['blob_ids'] == [blob['blob_id']] for item in findings))
        self.assertNotIn('https://example.invalid', json.dumps(findings))
        self.assertTrue(any('writable executable' in item['body']['title'] for item in findings))

    def test_sample_mismatch_does_not_create_assertions(self):
        self.base(overrides={'sha256': '0' * 64})
        with self.assertRaises(ValueError):
            assessment(self.controller, self.plan)
        self.assertEqual(self.controller.findings.catalog(self.sid)['findings'], [])

    def test_missing_report_cannot_finish_plan(self):
        self.finished_base()
        with self.assertRaises(ValueError):
            self.controller.plans.advance(self.plan['plan_id'])
        self.assertNotEqual(self.controller.plans.get(self.plan['plan_id'])['state'], 'finished')

    def test_tampered_blob_does_not_create_findings(self):
        blob = self.base()
        _, path = self.store.blob(self.sid, blob['blob_id'])
        path.chmod(0o600)
        path.write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            assessment(self.controller, self.plan)
        self.assertEqual(self.controller.findings.catalog(self.sid)['findings'], [])

    def test_success_report_contains_deterministic_findings(self):
        self.base()
        self.finished_base()
        value = self.controller.plans.advance(self.plan['plan_id'])
        self.assertEqual(value['state'], 'finished')
        self.assertEqual(value['static_assessment_policy'], POLICY)
        _, path = self.store.blob(self.sid, value['final_report']['blob_id'])
        report = json.loads(path.read_bytes())
        self.assertTrue(any(row['finding_id'] == identity(self.plan['plan_id'], 'scope') for row in report['findings']))
        self.assertFalse(report['scope']['full_analysis_complete'])

    def test_failed_session_leaves_immutable_partial_outcome(self):
        self.store.transition(self.sid, 'failed', 0)
        value = self.controller.plans.advance(self.plan['plan_id'])
        self.assertEqual(value['state'], 'failed')
        self.assertIsNotNone(value['terminal_report'])
        self.assertIsNone(value['final_report'])
        again = self.controller.plans.advance(self.plan['plan_id'])
        self.assertEqual(value['terminal_report'], again['terminal_report'])

    def test_legacy_policy_is_not_retroactively_applied(self):
        with self.store.db:
            self.store.db.execute('DELETE FROM plan_static_assessment WHERE plan=?', (self.plan['plan_id'],))
        self.finished_base()
        value = self.controller.plans.advance(self.plan['plan_id'])
        self.assertEqual(value['state'], 'finished')
        self.assertIsNone(value['static_assessment_policy'])
        self.assertEqual(self.controller.findings.catalog(self.sid)['findings'], [])


if __name__ == '__main__':
    unittest.main()
