#!/usr/bin/env python3
"""Trusted fixture client in a separate container; has caller key only, no PAT."""
import json
from pathlib import Path
import subprocess
import sys
import time

from client import Client


def main():
    config = '/run/lab/client.json'
    client = Client(config)
    for attempt in range(30):
        try:
            assert client.capabilities()['sample_execution'] is False
            break
        except Exception:
            if attempt == 29:
                raise RuntimeError('broker readiness timeout') from None
            time.sleep(1)
    process = subprocess.Popen([sys.executable, '-B', 'mcp_server.py', '--config', config],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    counter = 0
    def rpc(method, params=None):
        nonlocal counter
        counter += 1
        process.stdin.write(json.dumps({'jsonrpc':'2.0', 'id':counter, 'method':method, 'params':params or {}})+'\n')
        process.stdin.flush()
        result = json.loads(process.stdout.readline())
        assert result.get('id') == counter and 'error' not in result
        return result['result']
    def tool(name, arguments=None):
        result = rpc('tools/call', {'name':name, 'arguments':arguments or {}})
        assert result['isError'] is False
        text = result['content'][0]['text']
        assert Path('/run/lab/caller-token').read_text().strip() not in text
        return json.loads(text)
    try:
        assert rpc('initialize')['serverInfo']['name'] == 'artex-lab-preflight'
        assert len(rpc('tools/list')['tools']) == 4
        assert tool('lab_capabilities')['sample_execution'] is False
        rejected = rpc('tools/call', {'name':'shell', 'arguments':{'command':'not executed'}})
        assert rejected['isError'] is True
        pending = {}
        for profile in ('android-preflight', 'windows-preflight'):
            result = tool('lab_preflight_start', {'profile':profile})
            assert result['state'] == 'dispatched'
            sid = result['session_id']
            duplicate = client._request('POST', '/v1/sessions', {'session_id':sid, 'profile':profile})
            assert duplicate == result
            pending[sid] = profile
            print('PASS: MCP dispatch and duplicate suppression: '+profile, flush=True)
        deadline = time.monotonic() + 600
        while pending and time.monotonic() < deadline:
            for sid, profile in list(pending.items()):
                result = tool('lab_preflight_status', {'session_id':sid})
                if result['remote_status'] == 'completed':
                    assert result['conclusion'] == 'success'
                    assert type(result['run_id']) is int
                    # Cancelling a completed run must be a local no-op.
                    assert tool('lab_preflight_cancel', {'session_id':sid})['conclusion'] == 'success'
                    print('PASS: MCP correlated completion: '+profile+' run '+str(result['run_id']), flush=True)
                    del pending[sid]
            if pending:
                time.sleep(10)
        assert not pending, 'completion deadline exceeded; no automatic redispatch'
        print('PASS: actual broker -> GitHub -> caller-only MCP integration; no sample execution', flush=True)
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


if __name__ == '__main__':
    try:
        main()
    except Exception:
        raise SystemExit('Broker live fixture failed; details withheld, inspect trusted configuration and fixed preflights') from None
