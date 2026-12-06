"""Portable contracts for the disposable current-source browser proof only."""
import ast
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from evidence_store import EvidenceStore

SOURCE=Path(__file__).with_name('analysis_runtime_test.py')

class BrowserRuntimeContract(unittest.TestCase):
    def test_application_http_proxy_and_mcp_have_same_fixed_controller_boundary(self):
        source=SOURCE.read_text()
        self.assertIn('ARTEX_ANALYSIS_URL=http://analysis-controller:8793',source)
        self.assertIn('ARTEX_ANALYSIS_TOKEN_FILE=/run/analysis/caller-token',source)
        self.assertIn("'/app/lab/analysis_browser_fixture.cjs',input=json.dumps({'token':auth,'evidence':evidence}).encode()",source)
        self.assertNotIn('ARTEX_LAB_PAT',source)
    def test_fixed_browser_evidence_seed_is_valid_and_hash_bound(self):
        tree=ast.parse(SOURCE.read_text())
        seeds=[node.value.value for node in ast.walk(tree) if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='seed' for t in node.targets) and isinstance(node.value,ast.Constant)]
        self.assertEqual(len(seeds),1)
        with tempfile.TemporaryDirectory() as directory:
            output=io.StringIO()
            with contextlib.redirect_stdout(output):exec(seeds[0].replace("'/state/evidence'",repr(directory)),{})
            receipt=json.loads(output.getvalue());store=EvidenceStore(directory)
            try:
                artifacts=store.artifact_catalog(receipt['session_id'])['artifacts']
                self.assertEqual({row['kind'] for row in artifacts},{'screenshot','log','file'})
                for row in artifacts:
                    metadata,path=store.blob(receipt['session_id'],row['blob_id']);raw=path.read_bytes()
                    self.assertEqual(hashlib.sha256(raw).hexdigest(),metadata['sha256'])
                    if row['kind']=='screenshot':
                        self.assertTrue(raw.startswith(b'\x89PNG\r\n\x1a\n'))
                        self.assertEqual(int.from_bytes(raw[16:20],'big'),2)
                        self.assertEqual(int.from_bytes(raw[20:24],'big'),2)
                    if row['kind']=='file':self.assertEqual(metadata['sha256'],receipt['file_sha256'])
            finally:store.db.close()

if __name__=='__main__':unittest.main()
