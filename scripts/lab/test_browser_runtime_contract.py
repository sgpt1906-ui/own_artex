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
            with contextlib.redirect_stdout(output):exec(seeds[0].replace("'/state/evidence'",repr(directory)).replace('TASK','str(uuid.uuid4())').replace('SESSION','None'),{})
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

class PrivatePeerContextContract(unittest.TestCase):
    def test_context_is_run_scoped_role_separated_and_seed_is_consumed(self):
        import os
        from unittest.mock import patch
        from private_browser_context import context
        def derive(run):
            with patch.dict(os.environ,{'LAB_BROWSER_BOOTSTRAP_SEED':'owned-generated-context-seed'*2,'GITHUB_RUN_ID':run,'GITHUB_RUN_ATTEMPT':'1'}):
                value=context();self.assertNotIn('LAB_BROWSER_BOOTSTRAP_SEED',os.environ);return value
        first=derive('123');self.assertEqual(first,derive('123'))
        other=derive('124')
        for name in ('password','session_id','task_id','host'):self.assertNotEqual(first[name],other[name])
        self.assertNotEqual(first['session_id'],first['task_id'])
        self.assertEqual(len(first['password']),64)
    def test_only_private_ipv4_peer_destinations_are_allowed(self):
        from private_browser_context import tailnet_ipv4
        self.assertEqual(tailnet_ipv4('100.64.0.1'),'100.64.0.1')
        for value in ('127.0.0.1','10.0.0.1','8.8.8.8','100.128.0.1','::1','user@100.64.0.1','host.example'):
            with self.subTest(value=value),self.assertRaises(ValueError):tailnet_ipv4(value)
