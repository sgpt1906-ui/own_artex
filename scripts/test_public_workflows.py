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

    def test_hermes_route_is_reserved_private_serve_only(self):
        script = (ROOT / 'scripts/tailscale-up.sh').read_text()
        self.assertIn('HERMES_ENABLED="${ARTEX_HERMES_ENABLED:-0}"', script)
        self.assertIn('tailscale serve --bg --https=8443 off', script)
        self.assertIn('tailscale serve --bg --https=8443', script)
        self.assertNotIn('tailscale funnel 8443 off', script)
        self.assertIn('tailscale funnel status --json', script)
        self.assertIn('--hostname "$dns_name"', script)
        self.assertIn('verify_tailscale_hermes_route.py', script)
        self.assertNotIn('tailscale serve reset', script)
        self.assertNotIn('tailscale funnel --bg --https=8443', script)
        self.assertLess(script.index('tailscale serve status --json'),
                        script.index('tailscale serve --bg --https=8443 off'))

        compose = yaml.safe_load((ROOT / 'docker-compose.deploy.yml').read_text())
        app_ports = compose['services']['artex'].get('ports', [])
        self.assertFalse(any(':8443' in str(port) or ':9120' in str(port) for port in app_ports))
        workflow = (ROOT / '.github/workflows/run-artex.yml').read_text()
        self.assertIn("ARTEX_HERMES_ENABLED: ${{ vars.ARTEX_HERMES_ENABLED || '0' }}", workflow)
    def test_lab_credential_workflows_are_manual_owner_main_only(self):
        for name in ('lab-access-check', 'lab-dispatch-check', 'lab-broker-check', 'lab-runtime-check'):
            path = ROOT / f'.github/workflows/{name}.yml'
            data = yaml.safe_load(path.read_text())
            # PyYAML 1.1 interprets the unquoted YAML key 'on' as True.
            triggers = data.get('on', data.get(True))
            self.assertEqual(set(triggers), {'workflow_dispatch'}, name)
            expected_permissions = {'contents':'read'}
            if name == 'lab-runtime-check': expected_permissions['packages'] = 'read'
            self.assertEqual(data['permissions'], expected_permissions, name)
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

    def test_main_lab_opt_in_is_fail_closed_and_step_scoped(self):
        data = yaml.safe_load((ROOT / '.github/workflows/run-artex.yml').read_text())
        triggers = data.get('on',data.get(True))
        self.assertIs(triggers['workflow_dispatch']['inputs']['enable_lab_preflight']['default'],False)
        job = data['jobs']['run-artex']
        self.assertNotIn('ARTEX_LAB_PAT',job.get('env',{}))
        steps = job['steps']
        token_steps = [step for step in steps if 'ARTEX_LAB_PAT' in step.get('env',{})]
        self.assertEqual(len(token_steps),1)
        self.assertEqual(token_steps[0]['if'],'inputs.enable_lab_preflight')
        restore = next(i for i,step in enumerate(steps) if step.get('name','').startswith('Restore encrypted'))
        bootstrap = steps.index(token_steps[0])
        start = next(i for i,step in enumerate(steps) if step.get('name','').startswith('Start ARTEX privately'))
        self.assertLess(restore,bootstrap)
        self.assertLess(bootstrap,start)
        for step in steps:
            if 'ARTEX_LAB_PAT' in step.get('run',''):
                self.assertNotIn('GITHUB_ENV',step['run'].split('prepare_session.py')[0])

    def test_ci_read_only(self):
        data = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
        self.assertEqual(data['permissions'], {'contents': 'read'})

    def test_deployment_compose_is_fail_closed_and_hardened(self):
        data = yaml.safe_load((ROOT / 'docker-compose.deploy.yml').read_text())
        services = data['services']
        app = services['artex']
        runner = services['artex-runner']

        self.assertEqual(app['environment']['ARTEX_SANDBOX'], '${ARTEX_SANDBOX:-required}')
        self.assertEqual(app['environment']['ARTEX_STATEFUL_GUARD'], '${ARTEX_STATEFUL_GUARD:-on}')
        self.assertIn('capture-net', app['networks'])
        self.assertTrue(data['networks']['capture-net']['internal'])
        self.assertNotIn('egress-net', app['networks'])
        self.assertEqual(runner['security_opt'], ['no-new-privileges:true'])
        self.assertEqual(runner['cap_drop'], ['ALL'])
        self.assertEqual(runner['cap_add'], ['CHOWN'])
        self.assertNotIn('privileged', runner)
        self.assertEqual(runner['networks'], ['runner-net'])
        self.assertFalse(any('./keys' in str(mount) or '/app/keys' in str(mount)
                             for mount in runner['volumes']))
        self.assertEqual(runner['environment']['ARTEX_CAPTURE_UPSTREAM'],
                         '${ARTEX_CAPTURE_UPSTREAM-artex:8788}')
        self.assertEqual(runner['environment']['ARTEX_CAPTURE_NET'],
                         '${ARTEX_CAPTURE_NET:-capture-net}')
        self.assertFalse(data['networks']['egress-net'].get('internal', False))
        self.assertEqual(set(services['tailscale']['networks']), {'artex_front'})

    def test_live_session_sets_required_sandbox(self):
        text = (ROOT / '.github/workflows/run-artex.yml').read_text()
        self.assertIn('"ARTEX_SANDBOX=required"', text)
        self.assertIn('"ARTEX_STATEFUL_GUARD=on"', text)
        self.assertNotIn('"ARTEX_SANDBOX=off"', text)

if __name__ == '__main__':
    unittest.main()
