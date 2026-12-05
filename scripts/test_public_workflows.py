"""Baseline workflow regression checks; requires PyYAML."""
import pathlib
import unittest
import yaml
ROOT = pathlib.Path(__file__).resolve().parents[1]

class WorkflowSecurity(unittest.TestCase):
    def test_checkout_credentials(self):
        for path in (ROOT / '.github/workflows').glob('*.yml'):
            data = yaml.safe_load(path.read_text())
            for job in data['jobs'].values():
                for step in job.get('steps', []):
                    if step.get('uses', '').startswith('actions/checkout@'):
                        self.assertIs(step.get('with', {}).get('persist-credentials'), False, str(path))
    def test_privileged_entry_guards(self):
        for name, job in [('run-artex','run-artex'), ('stop-artex','request-stop'), ('build-image','verify-clean-context')]:
            data = yaml.safe_load((ROOT / f'.github/workflows/{name}.yml').read_text())
            guard = data['jobs'][job]['if']
            self.assertIn('github.actor == github.repository_owner', guard)
            self.assertIn("refs/heads/main", guard)
    def test_no_shell_tag_interpolation(self):
        text = (ROOT / '.github/workflows/run-artex.yml').read_text()
        self.assertNotIn('tag="${{ inputs.image_tag }}"', text)
        self.assertIn('default: "serve"', text)
    def test_ci_read_only(self):
        data = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
        self.assertEqual(data['permissions'], {'contents': 'read'})

if __name__ == '__main__':
    unittest.main()
