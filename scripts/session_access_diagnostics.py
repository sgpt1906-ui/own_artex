#!/usr/bin/env python3
"""Bounded trusted-host access diagnostics; never emits raw private output.

Run during session startup or on operator request, not as an ACL attestation.
No configuration mutation, credentials, URLs, addresses or peer identities leave
this process. A local status query cannot prove a phone can reach Serve.
"""
import argparse
import json
import subprocess

from serve_policy import validate

LIMIT = 262144


def command(argv):
    # Private command output is bounded by a temporary file rather than an
    # unbounded PIPE allocation. Never include exception text in public output.
    import os
    import signal
    import tempfile
    import time
    with tempfile.TemporaryFile() as output:
        process = None
        try:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output,
                                       stderr=subprocess.DEVNULL, start_new_session=True)
            deadline = time.monotonic() + 15
            while process.poll() is None:
                if time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > LIMIT:
                    return None
                time.sleep(0.05)
            output.seek(0)
            data = output.read(LIMIT + 1)
            if process.returncode != 0 or len(data) > LIMIT:
                return None
            return data
        except OSError:
            return None
        finally:
            if process is not None and process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()


def collect(compose_file, mode):
    base = ['docker', 'compose', '-f', compose_file, 'exec', '-T', 'tailscale']
    result = {'schema_version': 1, 'mode': mode,
              'node_running': False, 'node_health_warning': False,
              'internal_application_ready': False,
              'private_forwarding_verified': False,
              'independent_peer_reachability_verified': False,
              'tailnet_access_policy_verified': False,
              'browser_tls_verified': False}
    hostname = None
    raw = command(base + ['tailscale', 'status', '--json'])
    if raw is not None:
        try:
            status = json.loads(raw)
            result['node_running'] = status.get('BackendState') == 'Running'
            result['node_health_warning'] = bool(status.get('Health'))
            hostname = status.get('Self', {}).get('DNSName', '').rstrip('.')
        except (ValueError, TypeError, AttributeError):
            pass
    target = 'http://172.28.0.20:8787'
    # Exit status alone is not sufficient: insist on ready response and reject
    # unexpectedly large output. Do not print application response bodies.
    ready = command(base + ['wget', '-qO-', '-T', '8', target + '/api/ready'])
    result['internal_application_ready'] = ready is not None
    if mode in ('serve', 'serve-http') and hostname:
        raw = command(base + ['tailscale', 'serve', 'status', '--json'])
        if raw is not None:
            try:
                validate(json.loads(raw), hostname, target,
                         'http' if mode == 'serve-http' else 'https')
                result['private_forwarding_verified'] = True
            except (ValueError, TypeError, KeyError):
                pass
    if not result['node_running']:
        result['next_check'] = 'runner_node_registration'
    elif not result['internal_application_ready']:
        result['next_check'] = 'runner_internal_application'
    elif mode in ('serve', 'serve-http') and not result['private_forwarding_verified']:
        result['next_check'] = 'runner_serve_configuration'
    else:
        result['next_check'] = 'independent_peer_tcp_and_browser_access'
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compose-file', required=True)
    parser.add_argument('--mode', required=True, choices=('serve', 'serve-http', 'funnel'))
    parser.add_argument('--github-notice', action='store_true')
    args = parser.parse_args()
    prefix = '::notice title=Session access diagnostics::' if args.github_notice else ''
    print(prefix + json.dumps(collect(args.compose_file, args.mode), sort_keys=True))


if __name__ == '__main__':
    main()
