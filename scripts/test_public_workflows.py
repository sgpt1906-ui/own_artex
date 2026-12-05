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
    def test_lab_credential_workflows_are_manual_owner_main_only(self):
        for name in ('lab-access-check', 'lab-dispatch-check', 'lab-broker-check'):
            path = ROOT / f'.github/workflows/{name}.yml'
            data = yaml.safe_load(path.read_text())
            # PyYAML 1.1 interprets the unquoted YAML key 'on' as True.
            triggers = data.get('on', data.get(True))
            self.assertEqual(set(triggers), {'workflow_dispatch'}, name)
            self.assertEqual(data['permissions'], {'contents':'read'}, name)
            for job in data['jobs'].values():
                self.assertIn('github.actor == github.repository_owner', job['if'], name)
                self.assertIn("github.repository == 'sgpt1906-ui/own_artex'", job['if'], name)
                self.assertIn("github.ref == 'refs/heads/main'", job['if'], name)
                self.assertNotIn('ARTEX_LAB_PAT', job.get('env', {}), name)
                self.assertNotIn('outputs', job, name)
                for step in job.get('steps', []):
                    self.assertFalse(step.get('uses','').startswith('actions/upload-artifact@'), name)
            self.assertNotIn('ARTEX_LAB_PAT', data.get('env', {}), name)

    def test_lab_control_not_on_public_ingress(self):
        data = yaml.safe_load((ROOT / 'docker-compose.lab.yml').read_text())
        broker = data['services']['lab-broker']
        self.assertNotIn('ports', broker)
        self.assertNotIn('privileged', broker)
        self.assertTrue(broker['read_only'])
        self.assertEqual(broker['cap_drop'], ['ALL'])
        self.assertTrue(data['networks']['lab-control']['internal'])
        artex_mounts = data['services']['artex']['volumes']
        self.assertFalse(any('/pat:' in mount for mount in artex_mounts))
        for path in (ROOT / '.dockerignore', ROOT / '.gitignore'):
            text = path.read_text()
            self.assertIn('.lab-state', text)
            self.assertIn('.lab-secrets', text)

    def test_ci_read_only(self):
        data = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
        self.assertEqual(data['permissions'], {'contents': 'read'})

if __name__ == '__main__':
    unittest.main()
