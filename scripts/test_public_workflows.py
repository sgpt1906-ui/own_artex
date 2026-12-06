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
        self.assertEqual(len(token_steps),2)
        self.assertEqual(token_steps[0]['if'],'inputs.enable_lab_preflight')
        self.assertEqual(token_steps[1]['if'],"inputs.enable_analysis_experimental && ((inputs.analysis_worker_mode != 'none' && inputs.analysis_worker_mode != '') || (inputs.analysis_dynamic_mode != 'none' && inputs.analysis_dynamic_mode != ''))")
        self.assertIs(triggers['workflow_dispatch']['inputs']['enable_analysis_experimental']['default'],False)
        self.assertEqual(triggers['workflow_dispatch']['inputs']['analysis_worker_mode']['default'],'none')
        self.assertEqual(triggers['workflow_dispatch']['inputs']['analysis_dynamic_mode']['default'],'none')
        self.assertEqual(triggers['workflow_dispatch']['inputs']['analysis_dynamic_mode']['options'],['none','android','windows','both','android-network','network-both'])
        allocation = token_steps[1]['run']
        self.assertIn('prepare_analysis_allocators.py',allocation)
        self.assertNotIn('GITHUB_ENV',allocation)
        self.assertNotIn('docker run',allocation)
        self.assertIn('exec -T tailscale tailscale ip -4',allocation)
        self.assertNotIn('docker compose run',allocation)
        restore = next(i for i,step in enumerate(steps) if step.get('name','').startswith('Restore encrypted'))
        bootstrap = steps.index(token_steps[0])
        start = next(i for i,step in enumerate(steps) if step.get('name','').startswith('Start ARTEX privately'))
        self.assertLess(restore,bootstrap)
        self.assertLess(bootstrap,start)
        for step in steps:
            if 'ARTEX_LAB_PAT' in step.get('run',''):
                self.assertNotIn('GITHUB_ENV',step['run'].split('prepare_session.py')[0])

    def test_live_performance_peer_is_owner_read_only_without_state_authority(self):
        worker=yaml.safe_load((ROOT/'.github/workflows/lab-performance-session-check.yml').read_text())
        self.assertEqual(worker['permissions'],{'contents':'read','packages':'read','actions':'read'})
        job=worker['jobs']['peer']
        self.assertIn('github.actor == github.repository_owner',job['if'])
        self.assertIn('inputs.confirm_read_only_private_peer == true',job['if'])
        self.assertNotIn('env',job)
        for step in job['steps']:
            self.assertNotIn('ARTEX_DRIVE',str(step));self.assertNotIn('ARTEX_LAB_PAT',str(step));self.assertNotIn('NUMES_API_KEY',str(step))
            self.assertNotIn('upload-artifact',step.get('uses',''))

    def test_performance_mode_is_explicit_owner_source_gated_and_worker_scoped(self):
        data=yaml.safe_load((ROOT/'.github/workflows/run-artex.yml').read_text())
        triggers=data.get('on',data.get(True))
        self.assertIs(triggers['workflow_dispatch']['inputs']['performance_host_mode']['default'],False)
        self.assertIn('inputs.performance_host_mode == true',data['jobs']['run-artex']['if'])
        self.assertIn('models',data['permissions']);self.assertEqual(data['permissions']['models'],'read')
        worker=yaml.safe_load((ROOT/'.github/workflows/lab-performance-worker.yml').read_text())
        self.assertEqual(worker['permissions'],{'contents':'read','actions':'read'})
        self.assertEqual(set(worker['jobs']),{'android','windows'})
        for job in worker['jobs'].values():
            for guard in ('github.actor == github.repository_owner',"inputs.expected_sha != ''",'inputs.confirm_performance_host == true','inputs.confirm_submitted_execution == true'):
                self.assertIn(guard,job['if'])
            self.assertNotIn('env',job)
            pinned=[step for step in job['steps'] if step.get('with',{}).get('ref')=='${{ inputs.expected_sha }}']
            self.assertEqual(len(pinned),1)
            self.assertIn('--expected-sha',str(job['steps']))
            for step in job['steps']:
                self.assertNotIn('ARTEX_LAB_PAT',str(step));self.assertNotIn('ARTEX_DRIVE',str(step))
                self.assertNotIn('upload-artifact',step.get('uses',''))
            enrollment=next(i for i,step in enumerate(job['steps']) if 'ARTEX_PERFORMANCE_BOOTSTRAP_SEED' in step.get('env',{}))
            runtime=next(i for i,step in enumerate(job['steps']) if 'remote_dynamic_worker.py' in step.get('run','') or 'windows_restricted_worker.py' in step.get('run',''))
            self.assertLess(enrollment,runtime)
            self.assertNotIn('env',job['steps'][runtime])

    def test_submitted_workers_are_manual_exact_source_owner_gated_without_artifact_upload(self):
        for name,flag in (('lab-dynamic-android','ARTEX_DYNAMIC_ANDROID_ENABLED'),('lab-dynamic-windows','ARTEX_DYNAMIC_WINDOWS_ENABLED')):
            data=yaml.safe_load((ROOT/f'.github/workflows/{name}.yml').read_text())
            triggers=data.get('on',data.get(True))
            self.assertEqual(set(triggers),{'workflow_dispatch'})
            self.assertIs(triggers['workflow_dispatch']['inputs']['confirm_submitted_execution']['default'],False)
            self.assertEqual(data['permissions'],{'contents':'read'})
            job=data['jobs']['worker'];guard=job['if']
            for required in ('github.actor == github.repository_owner','github.sha == inputs.expected_sha',
                             'vars.ARTEX_DYNAMIC_REVIEWED_SHA == github.sha',flag,'inputs.confirm_submitted_execution == true'):
                self.assertIn(required,guard)
            self.assertNotIn('env',job)
            for step in job['steps']:
                self.assertFalse(step.get('uses','').startswith(('actions/upload-artifact@','actions/cache@')))
                self.assertNotIn('ARTEX_LAB_PAT',step.get('env',{}))
                self.assertNotIn('ARTEX_DRIVE_RCLONE_CONFIG',step.get('env',{}))
                if step.get('uses','').startswith('tailscale/github-action@'):
                    self.assertIs(step['with']['use-cache'],False)
            source=(ROOT/f'.github/workflows/{name}.yml').read_text()
            self.assertNotIn('continue-on-error',source)
            self.assertIn('Distinct reviewed worker identity tag required',source)
    def test_independent_peer_probe_is_manual_reviewed_and_keeps_origin_out_of_inputs(self):
        data=yaml.safe_load((ROOT/'.github/workflows/lab-private-peer-probe.yml').read_text())
        triggers=data.get('on',data.get(True));self.assertEqual(set(triggers),{'workflow_dispatch'})
        self.assertEqual(set(triggers['workflow_dispatch']['inputs']),{'expected_sha'})
        self.assertEqual(data['permissions'],{'contents':'read'})
        guard=data['jobs']['probe']['if']
        for required in ('github.actor == github.repository_owner','github.sha == inputs.expected_sha','ARTEX_PRIVATE_PEER_PROBE_ENABLED','ARTEX_PRIVATE_PEER_PROBE_REVIEWED_SHA'):
            self.assertIn(required,guard)
        for step in data['jobs']['probe']['steps']:
            self.assertNotIn('ARTEX_LAB_PAT',step.get('env',{}))
            self.assertNotIn('ARTEX_DRIVE_RCLONE_CONFIG',step.get('env',{}))
            self.assertFalse(step.get('uses','').startswith('actions/upload-artifact@'))

    def test_configuration_inventory_receives_only_boolean_expressions(self):
        data=yaml.safe_load((ROOT/'.github/workflows/lab-configuration-inventory.yml').read_text())
        self.assertEqual(data['permissions'],{'contents':'read'})
        job=data['jobs']['inventory']
        self.assertIn('github.actor == github.repository_owner',job['if'])
        self.assertEqual(len(job['steps']),1)
        step=job['steps'][0];self.assertEqual(step['shell'],'python')
        self.assertNotIn('uses',step)
        for name,expression in step['env'].items():
            self.assertTrue(name.startswith(('HAS_','GATE_')))
            self.assertTrue(expression.startswith('${{ '));self.assertTrue(expression.endswith(' }}'))
            self.assertTrue(" != ''" in expression or " == " in expression)
        self.assertNotIn('subprocess',step['run']);self.assertNotIn('urllib',step['run'])
        self.assertNotIn('os.environ.items',step['run']);self.assertNotIn('GITHUB_TOKEN',step['run'])

    def test_independent_browser_requires_owned_opt_in_and_separates_two_runners(self):
        data=yaml.safe_load((ROOT/'.github/workflows/lab-private-browser-check.yml').read_text())
        self.assertEqual(data['permissions'],{'contents':'read','packages':'read'})
        self.assertEqual(set(data['jobs']),{'host','peer'})
        for name,job in data['jobs'].items():
            self.assertEqual(job['runs-on'],'ubuntu-24.04')
            self.assertNotIn('needs',job)
            self.assertIn('github.actor == github.repository_owner',job['if'])
            self.assertIn('inputs.confirm_owned_private_http == true',job['if'])
            self.assertNotIn('env',job)
            self.assertEqual(sum('LAB_BROWSER_BOOTSTRAP_SEED' in step.get('env',{}) for step in job['steps']),1)
            for step in job['steps']:
                self.assertNotIn('ARTEX_LAB_PAT',str(step));self.assertNotIn('ARTEX_DRIVE',str(step))
                self.assertNotIn('upload-artifact',step.get('uses',''))

    def test_worker_key_bootstrap_is_owner_exact_sha_and_never_overwrites(self):
        data=yaml.safe_load((ROOT/'.github/workflows/lab-worker-key-bootstrap.yml').read_text())
        self.assertEqual(data['permissions'],{'contents':'read'})
        job=data['jobs']['bootstrap']
        for guard in ('github.actor == github.repository_owner','inputs.expected_sha == github.sha','inputs.confirm_generate_missing_keys == true'):
            self.assertIn(guard,job['if'])
        self.assertNotIn('env',job);self.assertEqual(len(job['steps']),1)
        step=job['steps'][0];self.assertEqual(set(step['env']),{'GH_TOKEN'})
        self.assertEqual(step['shell'],'python');self.assertNotIn('uses',step)
        self.assertIn('if name in present: continue',step['run'])
        self.assertIn('generated.encode()',step['run']);self.assertNotIn("'--body'",step['run'])
        self.assertNotIn('GITHUB_OUTPUT',step['run']);self.assertNotIn('GITHUB_ENV',step['run'])

    def test_ci_read_only(self):
        data = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
        self.assertEqual(data['permissions'], {'contents': 'read'})

if __name__ == '__main__':
    unittest.main()
