#!/usr/bin/env python3
"""Harmless concurrent atomic-macro and cancellation stress; no external I/O.

Private state is recreated in bounded rounds. Aggregate report has no identities.
Not an Android, cloud, network, Windows or LLM proof.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import threading
import time
import uuid

from session_controller import Controller


def uid(): return str(uuid.uuid4())


def exercise(controller,index):
    store=controller.evidence; sid=store.create(uid(),'android-fixture')['session_id']
    batch=uid(); steps=['fixture.prepare','fixture.launch','fixture.observe','fixture.stop']
    accepted=controller.batch(sid,batch,steps)
    assert controller.batch(sid,batch,steps)['operation_ids']==accepted['operation_ids']
    for position,operation in enumerate(accepted['operation_ids']):
        claim=controller.claim(sid)
        assert claim['operation']['operation_id']==operation
        assert controller.claim(sid)['operation'] is None
        if index%3==0 and position==0:
            controller.complete(sid,operation,'failed',{'harmless':True})
            assert controller.claim(sid)['stop']
            assert all(controller.operation(sid,op)['state']=='cancelled' for op in accepted['operation_ids'][1:])
            return 'failed'
        if index%3==1 and position==0:
            revision=store.session(sid)['revision']
            store.transition(sid,'cancelled',revision)
            # In-flight completion cannot reverse cancellation or run queued work.
            controller.complete(sid,operation,'succeeded',{'harmless':True})
            assert store.session(sid)['state']=='cancelled'
            assert controller.claim(sid)['stop']
            return 'cancelled'
        controller.complete(sid,operation,'succeeded',{'harmless':True})
    assert store.session(sid)['state']=='finished'
    assert controller.batch(sid,batch,steps)['existing']
    return 'finished'


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--seconds',type=int,default=60)
    parser.add_argument('--report',required=True);args=parser.parse_args()
    if not 1<=args.seconds<=7200: parser.error('test duration out of range')
    started=time.monotonic();counts={'failed':0,'cancelled':0,'finished':0};rounds=0
    path=Path(args.report);path.parent.mkdir(parents=True,exist_ok=True)
    def save(complete):
        value={'complete':complete,'seconds':round(time.monotonic()-started,2),'concurrent_threads':4,
               'sessions':sum(counts.values()),'terminal_states':counts,'rounds':rounds,'external_requests':0,'sample_execution':False}
        temporary=path.with_suffix('.tmp');temporary.write_text(json.dumps(value,indent=2)+'\n');temporary.replace(path)
        return value
    while time.monotonic()-started<args.seconds:
        with tempfile.TemporaryDirectory(prefix='artex-concurrency-') as root:
            root=Path(root);(root/'workspace').mkdir();controller=Controller(root/'state',root/'workspace')
            try:
                with ThreadPoolExecutor(max_workers=4) as pool:
                    for offset in range(0,400,4):
                        if time.monotonic()-started>=args.seconds:break
                        results=list(pool.map(lambda index:exercise(controller,index),range(offset,offset+4)))
                        for result in results: counts[result]+=1
                rounds+=1;save(False)
            finally: controller.evidence.db.close()
    print(json.dumps(save(True)))

if __name__=='__main__': main()
