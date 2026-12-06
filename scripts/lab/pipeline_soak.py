#!/usr/bin/env python3
"""Offline integrated journal/queue/evidence durability stress, harmless bytes.

No GitHub, tailnet, Docker, emulator, LLM or cloud requests. Aggregate report only.
State is periodically recreated to bound local disk use.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
import time
import uuid

from evidence_store import EvidenceStore
from session_controller import Controller


def uid(): return str(uuid.uuid4())


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--seconds',type=int,default=60); parser.add_argument('--report',required=True)
    args=parser.parse_args()
    if not 1<=args.seconds<=7200: parser.error('seconds must be 1..7200')
    start=time.monotonic(); sessions=duplicates=blobs=checkpoints=ambiguous=0
    report_path=Path(args.report); report_path.parent.mkdir(parents=True,exist_ok=True)
    def report(complete):
        value={'complete':complete,'seconds':round(time.monotonic()-start,2),'sessions':sessions,'duplicates_suppressed':duplicates,
               'blobs_verified':blobs,'checkpoints_verified':checkpoints,'ambiguous_actions_preserved':ambiguous,
               'real_external_requests':0,'sample_execution':False}
        temporary=report_path.with_suffix('.tmp'); temporary.write_text(json.dumps(value,indent=2)+'\n'); temporary.replace(report_path)
        return value
    while time.monotonic()-start<args.seconds:
        with tempfile.TemporaryDirectory(prefix='artex-pipeline-soak-') as root:
            root=Path(root); workspace=root/'workspace'; workspace.mkdir()
            controller=Controller(root/'state',workspace); store=controller.evidence
            try:
                for index in range(1000):
                    if time.monotonic()-start>=args.seconds: break
                    sid=store.create(uid(),'android-fixture')['session_id']
                    op=uid(); controller.submit(sid,op,'fixture.prepare',{})
                    for _ in range(4):
                        assert controller.submit(sid,op,'fixture.prepare',{})['state']=='queued'; duplicates+=1
                    claimed=controller.claim(sid); assert claimed['operation']['operation_id']==op
                    assert controller.claim(sid)['operation'] is None
                    if index%17==0:
                        with store.db: store.db.execute("UPDATE operations SET state='ambiguous' WHERE id=?",(op,))
                        assert controller.claim(sid)['blocked']; ambiguous+=1
                    controller.complete(sid,op,'succeeded',{'fixture':True})
                    assert store.session(sid)['state']=='ready'
                    raw=b'HARMLESS PIPELINE EVIDENCE '+str(index).encode()
                    item=store.put_blob(sid,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
                    assert store.blob(sid,item['blob_id'])[1].read_bytes()==raw; blobs+=1
                    session=store.session(sid); store.transition(sid,'cancelled',session['revision'])
                    assert controller.claim(sid)['stop']; sessions+=1
                    if index%50==0:
                        destination=root/('checkpoint-'+str(index)); manifest=store.checkpoint(destination)
                        import sqlite3
                        from contextlib import closing
                        with closing(sqlite3.connect(destination/'evidence.sqlite3')) as snapshot:
                            maximum=snapshot.execute('SELECT coalesce(max(seq),0) FROM events').fetchone()[0]
                            assert maximum==manifest['sequence']
                            assert len(manifest['blobs'])==snapshot.execute('SELECT count(*) FROM blobs').fetchone()[0]
                        store.acknowledge(manifest['sequence'],uid()); checkpoints+=1; report(False)
            finally: store.db.close()
    print(json.dumps(report(True)))

if __name__=='__main__': main()
