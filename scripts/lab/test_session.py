import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import prepare_session as session
from prepare_secrets import prepare


class SessionTests(unittest.TestCase):
    def test_paths_only_compose_and_secret_separation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root/'compose.json'
            def local_prepare(secrets,state,pat):
                return prepare(secrets,state,pat,os.getuid(),os.getuid(),os.getgid())
            def compose(args,**kwargs):
                self.assertNotIn('ARTEX_LAB_PAT',kwargs['env'])
                self.assertEqual(kwargs['env']['ARTEX_LAB_STATE_DIR'],str(root/'.lab-runtime-state'))
                return subprocess.CompletedProcess(args,0,json.dumps({'services':{'lab-broker':{},'tailscale':{'environment':{'TS_AUTHKEY':''}}}}).encode(),b'')
            with patch.object(session,'ROOT',root), patch.object(session,'prepare',side_effect=local_prepare), \
                 patch.object(session.subprocess,'run',side_effect=compose), \
                 patch.dict(os.environ,{'ARTEX_LAB_PAT':'not-inherited'}):
                session.prepare_session(root/'runtime',output,'DUMMY_ONLY_'+'x'*40)
            self.assertNotIn('DUMMY_ONLY',output.read_text())
            self.assertEqual(json.loads(output.read_text())['services']['tailscale']['environment']['TS_AUTHKEY'],'${TS_AUTHKEY:-}')
            self.assertEqual(output.stat().st_mode & 0o777,0o600)
            self.assertEqual((root/'runtime/secrets/pat').stat().st_mode & 0o777,0o400)
            self.assertNotEqual((root/'runtime/secrets/pat').read_text(),(root/'runtime/secrets/caller-agent').read_text())
            self.assertEqual(json.loads((root/'runtime/policy.json').read_text())['repository'],'sgpt1906-ui/Artex-Lab')
    def test_existing_output_rejected_before_secret_write(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root/'compose.json'; output.write_text('keep')
            with patch.object(session,'prepare') as prepare_mock:
                with self.assertRaises(ValueError): session.prepare_session(root/'runtime',output,'DUMMY_ONLY_'+'x'*40)
                prepare_mock.assert_not_called()
            self.assertEqual(output.read_text(),'keep')


if __name__ == '__main__': unittest.main()
