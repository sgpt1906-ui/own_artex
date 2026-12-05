#!/usr/bin/env python3
"""Paced local durability/concurrency soak using fake GitHub, no credentials.

For deliberate endurance validation only; not part of normal fast CI.
"""
import argparse
import concurrent.futures
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import uuid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds', type=int, default=1800)
    parser.add_argument('--report', required=True)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600:
        raise SystemExit('duration outside test range')
    spec = importlib.util.spec_from_file_location('broker', Path(__file__).with_name('broker.py'))
    broker_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(broker_module)
    class FakeGitHub:
        def __init__(self):
            self.calls = 0
        def dispatch(self, profile, sid):
            self.calls += 1
    started = time.monotonic()
    rounds = 0
    duplicates = 0
    with tempfile.TemporaryDirectory() as directory:
        github = FakeGitHub()
        service = broker_module.Broker(Path(directory)/'soak.db', github, dispatch_limit=100000)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            while time.monotonic() - started < args.seconds:
                sid = str(uuid.uuid4())
                request = {'session_id': sid, 'profile': 'android-preflight'}
                results = list(pool.map(lambda _: service.submit(request), range(8)))
                assert all(item['state'] in ('dispatching', 'dispatched') for item in results)
                assert service.get(sid)['state'] == 'dispatched'
                rounds += 1
                duplicates += 7
                assert github.calls == rounds
                if rounds % 30 == 0:
                    service.db.close()
                    service = broker_module.Broker(Path(directory)/'soak.db', github, dispatch_limit=100000)
                    assert service.get(sid)['state'] == 'dispatched'
                report = {'duration_seconds': round(time.monotonic()-started, 2),
                          'rounds': rounds, 'dispatch_calls': github.calls,
                          'duplicate_requests_suppressed': duplicates,
                          'complete': False, 'real_github_requests': 0}
                Path(args.report).write_text(json.dumps(report, indent=2)+'\n')
                # Deliberate 2Hz endurance load, not a service-readiness polling loop.
                time.sleep(0.5)
        service.db.close()
    report.update(duration_seconds=round(time.monotonic()-started, 2), complete=True)
    Path(args.report).write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report))

if __name__ == '__main__':
    main()
