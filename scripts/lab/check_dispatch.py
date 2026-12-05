#!/usr/bin/env python3
"""Trusted host-only smoke test; fixed harmless workflow, no secret outputs."""
import json
import os
import time
import urllib.request
import uuid

from check_access import AccessError, NoRedirect, REPOSITORY

WORKFLOW = 'lab-preflight.yml'
PROFILES = ('android-preflight', 'windows-preflight')


def request_api(token, suffix, payload=None, opener=None):
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request('https://api.github.com/repos/' + REPOSITORY + suffix,
        data=None if payload is None else json.dumps(payload).encode(),
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                 'Content-Type': 'application/json', 'X-GitHub-Api-Version': '2022-11-28',
                 'User-Agent': 'artex-lab-dispatch-check'})
    try:
        with opener.open(request, timeout=20) as response:
            raw = response.read(1048577)
            if payload is not None:
                if response.status != 204:
                    raise AccessError('Dispatch not accepted')
                return None
            if response.status != 200 or len(raw) > 1048576:
                raise AccessError('Unexpected API response')
            return json.loads(raw)
    except (OSError, ValueError):
        raise AccessError('Lab API request failed; check selected repository and Actions read/write permission') from None


def matching_runs(runs, session, sha):
    return [r for r in runs if r.get('display_title') == 'Lab preflight ' + session
            and r.get('event') == 'workflow_dispatch' and r.get('head_branch') == 'main'
            and r.get('head_sha') == sha and r.get('path') == '.github/workflows/' + WORKFLOW
            and r.get('actor', {}).get('login', '').lower() == REPOSITORY.split('/')[0].lower()]


def main():
    token = os.environ.pop('ARTEX_LAB_PAT', '')
    if not 32 <= len(token) <= 4096 or any(c.isspace() for c in token):
        raise AccessError('Saved lab credential missing or invalid')
    sha = request_api(token, '/commits/main')['sha']
    pending = {}
    for profile in PROFILES:
        session = str(uuid.uuid4())
        # Never retry an ambiguous dispatch: reconcile manually instead.
        request_api(token, '/actions/workflows/' + WORKFLOW + '/dispatches',
                    {'ref': 'main', 'inputs': {'session_id': session, 'profile': profile}})
        pending[session] = profile
        print('Accepted harmless preflight: ' + profile, flush=True)
    deadline = time.monotonic() + 600
    while pending and time.monotonic() < deadline:
        runs = request_api(token, '/actions/workflows/' + WORKFLOW + '/runs?event=workflow_dispatch&branch=main&per_page=100')['workflow_runs']
        for session, profile in list(pending.items()):
            matches = matching_runs(runs, session, sha)
            if len(matches) > 1:
                raise AccessError('Ambiguous run correlation; manual reconciliation required')
            if matches and matches[0].get('status') == 'completed':
                run = matches[0]
                if type(run.get('id')) is not int:
                    raise AccessError('Invalid run identifier')
                print(profile + ': ' + ('SUCCESS' if run.get('conclusion') == 'success' else 'FAILED')
                      + ' https://github.com/' + REPOSITORY + '/actions/runs/' + str(run['id']), flush=True)
                if run.get('conclusion') != 'success':
                    raise AccessError('Harmless preflight did not succeed')
                del pending[session]
        if pending:
            time.sleep(10)
    if pending:
        raise AccessError('Preflight wait timed out; inspect lab runs before retrying')
    print('Both isolated preflights passed; Actions dispatch/write and run correlation verified.')


if __name__ == '__main__':
    try:
        main()
    except (AccessError, KeyError, TypeError):
        raise SystemExit('Dispatch verification failed; inspect fixed lab workflow and credential permissions. No automatic redispatch.') from None
