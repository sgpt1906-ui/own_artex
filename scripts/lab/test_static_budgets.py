"""Directed generated inputs for static selection/metadata budgets, not malware."""
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
import zipfile

from static_worker import analyze,STRING_SCAN

class StaticBudget(unittest.TestCase):
    def analyze(self,raw):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'fixture';path.write_bytes(raw);value=analyze(path)
        self.assertEqual(value['sha256'],hashlib.sha256(raw).hexdigest())
        self.assertEqual(value['length'],len(raw));self.assertFalse(value['scope']['sample_execution'])
        self.assertLessEqual(len(value['strings']),100)
        return value
    def test_one_very_long_ascii_candidate_is_truncated(self):
        value=self.analyze(b'A'*(STRING_SCAN+1024))
        self.assertEqual(value['scope']['strings_scan_bytes'],STRING_SCAN)
        self.assertEqual(len(value['strings']),1);self.assertTrue(value['strings'][0]['truncated'])
        self.assertEqual(len(value['strings'][0]['value']),200)
    def test_wide_candidates_cannot_starve_ascii_selection(self):
        value=self.analyze(b'A\0'*100000+b'\x01'+b'ordinary_ascii_fixture\x01'*200)
        self.assertEqual(value['scope']['utf16le_candidates_returned'],50)
        self.assertEqual(value['scope']['ascii_candidates_returned'],50)
        self.assertTrue(value['scope']['strings_limit_reached'])
        self.assertEqual([row['offset'] for row in value['strings']],sorted(row['offset'] for row in value['strings']))
    def test_literal_indicator_lists_are_capped(self):
        raw=b' '.join(('https://fixture'+str(index)+'.example.invalid/path').encode() for index in range(1000))
        value=self.analyze(raw)['content']['literal_indicators']
        self.assertEqual(len(value['literal_urls']),64);self.assertEqual(len(value['domain_candidates']),64)
        self.assertFalse(value['network_requests_performed'])
    def test_high_ratio_apk_entry_is_not_decoded_or_extracted(self):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w',compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('AndroidManifest.xml',b'A'*1024**2)
            archive.writestr('../fixture',b'not extracted')
        value=self.analyze(stream.getvalue())['content']
        self.assertTrue(value['zip']['traversal_names_present']);self.assertFalse(value['zip']['archive_extracted'])
        self.assertEqual(value['apk']['manifest']['status'],'entry_budget_or_encryption')
        self.assertEqual(value['apk']['decompressed_bytes_inspected'],0)

if __name__=='__main__':unittest.main()
