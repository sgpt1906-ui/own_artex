"""Current-source package proof must not be masked by a mounted source tree."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import verify_current_app as package
from analysis_mcp import TOOLS

class PackageContracts(unittest.TestCase):
    def test_packaged_hashes_must_match_without_mounts_or_credentials(self):
        files={name:hashlib.sha256(Path(package.__file__).with_name(name).read_bytes()).hexdigest() for name in package.FILES}
        with patch.object(package.subprocess,'run',return_value=SimpleNamespace(stdout=json.dumps({'files':files,'tools':len(TOOLS)}).encode())) as run:
            package.verify('owned-current:test')
            args=run.call_args.args[0]
            self.assertNotIn('-v',args);self.assertNotIn('--mount',args);self.assertNotIn('--env',args);self.assertNotIn('-e',args)
            self.assertIn('none',args)
        files['analysis_mcp.py']='0'*64
        with patch.object(package.subprocess,'run',return_value=SimpleNamespace(stdout=json.dumps({'files':files,'tools':len(TOOLS)}).encode())):
            with self.assertRaises(ValueError):package.verify('owned-current:test')
    def test_current_source_image_copies_the_same_client_bundle_as_release(self):
        root=Path(__file__).resolve().parents[2]
        line='COPY '+' '.join('scripts/lab/'+name for name in package.FILES)+' /app/lab/'
        self.assertIn(line,(root/'Dockerfile.lab-current-app').read_text())
        self.assertIn(line,(root/'Dockerfile').read_text())

if __name__=='__main__':unittest.main()
