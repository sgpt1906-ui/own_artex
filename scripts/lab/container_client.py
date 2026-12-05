"""Runs inside the agent-like test container with ONLY dummy caller/session keys."""
import base64
import hashlib
import json
import os
from pathlib import Path
import time
import urllib.error
import urllib.request
import uuid

caller = Path('/run/caller-token').read_text().strip()
session_key = Path('/run/session-token').read_text().strip()
sid = os.environ['FIXTURE_SESSION_ID']
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(host, path, token, value=None):
    data = None if value is None else json.dumps(value).encode()
    req = urllib.request.Request(host+path, data, {'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    with http.open(req, timeout=5) as response:
        return json.load(response)


def rpc(method, params=None):
    envelope = {'version':1,'session_id':sid,'operation_id':str(uuid.uuid4()),'timestamp':int(time.time()),
                'method':method,'params':params or {}}
    return request('http://fixture-worker:8792','/v1/rpc',session_key,envelope)['result']


def main():
    deadline = time.monotonic()+30
    while True:
        try:
            cap = request('http://fixture-broker:8791','/v1/capabilities',caller)
            assert rpc('capabilities')['sample_execution'] is False
            break
        except (OSError, urllib.error.URLError):
            if time.monotonic() > deadline:
                raise RuntimeError('fixture services did not become ready') from None
            time.sleep(0.2)
    assert cap['sample_execution'] is False
    recovered = request('http://fixture-broker:8791','/v1/sessions/'+sid,caller)
    assert recovered['state'] == 'uncertain' and recovered['run_id'] is None
    if os.environ.get('FIXTURE_EXPECT_RESUME') == '1':
        previous=rpc('fixture.observe')
        assert previous['value'] == 9 and previous['sequence'] >= 1
    assert not Path('/var/run/docker.sock').exists()
    assert not Path('/run/secrets/pat').exists()
    assert not Path('/run/pat').exists()
    assert not ({'ARTEX_LAB_PAT', 'GITHUB_TOKEN', 'GH_TOKEN', 'PAT'} & set(os.environ))
    assert os.getuid() == 10002
    try:
        Path('/opt/lab/unauthorized-write').write_text('test')
        raise AssertionError('root filesystem writable')
    except OSError:
        pass
    try:
        request('http://fixture-broker:8791','/v1/capabilities','invalid')
        raise AssertionError('missing auth boundary')
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
    try:
        request('http://fixture-broker:8791','/v1/sessions',caller,
                {'session_id':str(uuid.uuid4()),'profile':'android-preflight','repository':'attacker/repo'})
        raise AssertionError('repository override accepted')
    except urllib.error.HTTPError as exc:
        assert exc.code == 400
    value = rpc('fixture.batch', {'steps':[{'action':'advance','value':9},{'action':'assert','value':9}]})
    assert value['observations'][-1]['value'] == 9
    assert rpc('events.read', {'after':0})['events'][0]['value'] == 9
    data = b'harmless cross-container file transfer\x00'*8000
    upload = rpc('transfer.begin', {'length':len(data),'sha256':hashlib.sha256(data).hexdigest()})['upload_id']
    for offset in range(0,len(data),128*1024):
        rpc('transfer.chunk', {'upload_id':upload,'offset':offset,'data':base64.b64encode(data[offset:offset+128*1024]).decode()})
    assert rpc('transfer.finish', {'upload_id':upload})['verified']
    received = b''
    while len(received)<len(data):
        chunk = rpc('transfer.read', {'upload_id':upload,'offset':len(received),'length':128*1024})
        received += base64.b64decode(chunk['data'])
    assert data == received
    print('PASS: live fixture RPC, verified file roundtrip, authentication and container credential separation')


if __name__ == '__main__':
    main()
