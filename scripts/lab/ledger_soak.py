#!/usr/bin/env python3
"""Offline sustained WAL checkpoint/recovery test; no secrets or real dispatch."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import time
import uuid

from broker import Broker
from ledger import backup


class FakeGitHub:
    def __init__(self): self.calls = 0
    def dispatch(self, profile, sid):
        self.calls += 1
        time.sleep(0.005)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds',type=int,required=True)
    parser.add_argument('--report',required=True)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600: raise SystemExit('invalid duration')
    start = time.monotonic()
    rounds = recovered = uncertain = 0
    report = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        while time.monotonic()-start < args.seconds:
            with tempfile.TemporaryDirectory(prefix='artex-ledger-soak-') as directory:
                root = Path(directory)
                source_github, restored_github = FakeGitHub(), FakeGitHub()
                source = Broker(root/'broker.db',source_github)
                target = None
                try:
                    source.db.execute('PRAGMA journal_mode=WAL')
                    source.submit({'session_id':str(uuid.uuid4()),'profile':'android-preflight'})
                    requests = [{'session_id':str(uuid.uuid4()),'profile':'windows-preflight'} for _ in range(8)]
                    futures = [pool.submit(source.submit,request) for request in requests]
                    checkpoint = root/'checkpoint.db'
                    backup(root,checkpoint)
                    for future in futures: future.result()
                    target = Broker(checkpoint,restored_github)
                    rows = target.db.execute('SELECT id,profile,state FROM sessions').fetchall()
                    for sid,profile,state in rows:
                        result = target.submit({'session_id':sid,'profile':profile})
                        assert result['state'] != 'dispatching'
                        uncertain += int(result['state'] == 'uncertain')
                    assert restored_github.calls == 0
                    assert len(rows) >= 1
                    recovered += len(rows)
                finally:
                    source.db.close()
                    if target is not None: target.db.close()
            rounds += 1
            report = {'complete':False,'duration_seconds':round(time.monotonic()-start,2),
                      'concurrent_checkpoints':rounds,'recovered_sessions':recovered,
                      'ambiguous_sessions_preserved':uncertain,'restored_redispatches':0,
                      'real_github_requests':0}
            Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
            time.sleep(0.1)
    report.update(complete=True,duration_seconds=round(time.monotonic()-start,2))
    Path(args.report).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))


if __name__ == '__main__': main()
