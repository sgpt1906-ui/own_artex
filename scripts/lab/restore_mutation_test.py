#!/usr/bin/env python3
"""Seeded generated-fixture archive mutation test; no keys or cloud remote.

Core semantic/hash validation and atomic rejection are checked, not original
writer identity or rollback resistance. Mutations in unused tar padding can
legitimately pass. Accepted fixtures are queried and discarded after validation.
"""
import hashlib,io,json,pathlib,random,shutil,sqlite3,sys,tarfile,tempfile,time
import argparse
arguments=argparse.ArgumentParser()
arguments.add_argument('--seconds',type=float,default=15)
arguments.add_argument('--seed',type=int,default=6062026)
args=arguments.parse_args()
if not 0<args.seconds<=1800:raise SystemExit('Choose a test duration from 0 to 1800 seconds')
from test_expansion import Expansion
from evidence_restore import restore
from evidence_store import EvidenceStore
rng=random.Random(args.seed);test=Expansion('test_restore_cursor_mismatch_never_installs_state');test.setUp()
archive,manifest=test.archive();original=archive.read_bytes();root=test.root
accepted=rejected=0;deadline=time.monotonic()+args.seconds;start=time.monotonic()
try:
    while time.monotonic()<deadline:
        data=bytearray(original)
        if rng.random()<.85:
            for _ in range(rng.randint(1,15)):
                pos=rng.randrange(len(data));data[pos]=rng.randrange(256)
            if rng.random()<.25:data=data[:rng.randrange(len(data))]
        candidate=root/'mutated.tar';candidate.write_bytes(data);destination=root/'fuzz-restored'
        try:restore(candidate,destination,max_bytes=2*1024**2,expected_sequence=manifest['sequence'])
        except Exception:
            rejected+=1
            if destination.exists():raise AssertionError('rejected restore installed partial destination')
        else:
            accepted+=1;store=EvidenceStore(destination/'evidence')
            try:
                for (identity,) in store.db.execute('SELECT id FROM sessions').fetchall():
                    observed=store.session(identity)
                    assert observed['profile'] in ('static','android-fixture','windows-fixture')
                assert not store.db.execute('SELECT count(*) FROM worker_keys').fetchone()[0]
            finally:store.db.close()
            shutil.rmtree(destination)
        total=accepted+rejected
        if total%10000==0:print(json.dumps({'cases':total,'accepted_integrity_checked':accepted,'rejected_without_install':rejected,'seconds':round(time.monotonic()-start,2)}),flush=True)
        time.sleep(.003)
finally:test.tearDown()
print(json.dumps({'cases':accepted+rejected,'accepted_integrity_checked':accepted,'rejected_without_install':rejected,'seconds':round(time.monotonic()-start,2),'result':'pass'}),flush=True)
