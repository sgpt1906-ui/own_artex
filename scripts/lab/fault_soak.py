#!/usr/bin/env python3
"""Offline fixture RPC endurance with replay/concurrency/restarts and faults.

No GitHub calls, credentials, samples, external networking or arbitrary commands.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import random
import tempfile
import time
import uuid

from broker import Rejected
from rpc import Engine


def round_trip(root, rng, pool):
    sid = str(uuid.uuid4())
    engine = Engine(root, sid)
    def envelope(method, params=None):
        return {'version':1, 'session_id':sid, 'operation_id':str(uuid.uuid4()),
                'timestamp':int(time.time()), 'method':method, 'params':params or {}}
    def call(method, params=None):
        return engine.handle(envelope(method, params))['result']
    def rejected(request):
        try:
            engine.handle(request)
        except Rejected:
            return
        raise AssertionError('fault was not rejected')
    try:
        value = rng.randrange(1000)
        request = envelope('fixture.batch', {'steps':[{'action':'advance', 'value':value}]})
        results = list(pool.map(lambda _: engine.handle(request), range(8)))
        assert all(result == results[0] for result in results)
        assert call('fixture.observe')['sequence'] == 1
        rejected({**request, 'params':{'steps':[{'action':'advance','value':(value+1)%1000}]}})
        rejected(envelope('fixture.batch', {'steps':[{'action':'advance','value':123},
                                                    {'action':'assert','value':124}]}))
        rejected({**envelope('fixture.observe'), 'session_id':str(uuid.uuid4())})
        rejected({**envelope('fixture.observe'), 'timestamp':0})
        assert call('fixture.observe')['sequence'] == 1
        data = rng.randbytes(rng.randrange(1, 196608))
        upload = call('transfer.begin', {'length':len(data), 'sha256':hashlib.sha256(data).hexdigest()})['upload_id']
        offset = 0
        while offset < len(data):
            chunk = data[offset:offset+rng.randrange(1024, 65537)]
            operation = envelope('transfer.chunk', {'upload_id':upload,'offset':offset,
                                  'data':base64.b64encode(chunk).decode()})
            first = engine.handle(operation)
            assert engine.handle(operation) == first
            offset += len(chunk)
        assert call('transfer.finish', {'upload_id':upload})['verified']
        engine.db.close()
        engine = Engine(root, sid)
        assert engine.handle(request) == results[0]
        assert call('fixture.observe')['sequence'] == 1
        observed = bytearray()
        while len(observed) < len(data):
            reply = call('transfer.read', {'upload_id':upload,'offset':len(observed),'length':65536})
            observed.extend(base64.b64decode(reply['data'], validate=True))
        assert bytes(observed) == data
        assert call('operations.get', {'operation_id':request['operation_id']})['operation'] == results[0]
        return len(data)
    finally:
        engine.db.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds', type=int, required=True)
    parser.add_argument('--report', required=True)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600:
        raise SystemExit('invalid endurance duration')
    rng = random.Random(20261206)
    start = time.monotonic()
    rounds, total = 0, 0
    report = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        while time.monotonic()-start < args.seconds:
            with tempfile.TemporaryDirectory(prefix='artex-rpc-fault-') as directory:
                total += round_trip(directory, rng, pool)
            rounds += 1
            report = {'complete':False, 'duration_seconds':round(time.monotonic()-start,2),
                      'rounds':rounds, 'verified_transfer_bytes':total,
                      'concurrent_duplicates_suppressed':rounds*7,
                      'faults_rejected':rounds*4, 'restart_recoveries':rounds,
                      'real_github_requests':0, 'sample_execution':False}
            Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
            # Paced sustained test load, not a service-readiness polling loop.
            time.sleep(0.5)
    report.update(complete=True, duration_seconds=round(time.monotonic()-start,2))
    Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__ == '__main__': main()
