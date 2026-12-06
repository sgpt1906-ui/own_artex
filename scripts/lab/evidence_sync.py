#!/usr/bin/env python3
"""Opt-in trusted-host periodic encrypted evidence checkpoints.

No service listener or agent tool. Run outside controller/guest containers with a
private rclone config and public age recipient; no decryption identity needed.
Each checkpoint is currently a full bundle, not an incremental object chain.
"""
import argparse
import fcntl
import os
from pathlib import Path
import signal
import threading
import time

from evidence_checkpoint import publish
from evidence_store import EvidenceStore


def synchronize(state,remote,recipient,stop,interval=60,publisher=publish,clock=time.monotonic,wait=None):
    if type(interval) is not int or not 30<=interval<=3600: raise ValueError('checkpoint cadence policy')
    wait=wait or stop.wait
    failures=committed=0; last=None
    while not stop.is_set():
        started=clock()
        try:
            last=publisher(state,remote,recipient); committed+=1; failures=0
        except Exception:
            failures+=1
            # Fixed output only. Local evidence is not advertised as durable.
            print('Private evidence checkpoint unavailable; recent local evidence remains at risk',flush=True)
        delay=max(1,interval-(clock()-started)) if not failures else min(300,interval*(2**min(failures-1,3)))
        if wait(delay): break
    # One final best-effort checkpoint on graceful termination. A hard provider
    # kill cannot guarantee this step, so periodic remote commits are essential.
    try: last=publisher(state,remote,recipient); committed+=1
    except Exception:
        print('Final private evidence checkpoint failed; last remote cursor remains authoritative',flush=True)
        return {'committed':committed,'final_checkpoint':False,'last':last}
    return {'committed':committed,'final_checkpoint':True,'last':last}


def publish_changed(state,remote,recipient,catalog=False):
    """Avoid idle evidence-only bundles; quarantine writes are not journaled yet."""
    store=EvidenceStore(Path(state)/'evidence')
    try:
        cursor=store.durability()
        samples=Path(state)/'samples'
        has_samples=samples.exists() and any(not p.name.startswith('.') for p in samples.iterdir())
        if cursor['bundle_id'] and not cursor['evidence_at_risk'] and not has_samples:
            return {'bundle_id':cursor['bundle_id'],'sequence':cursor['remote_sequence'],'unchanged':True}
    finally: store.db.close()
    return publish(state,remote,recipient,publish_catalog=catalog)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--state-dir',required=True); parser.add_argument('--remote',required=True)
    parser.add_argument('--recipient-file',required=True); parser.add_argument('--interval',type=int,default=60)
    parser.add_argument('--publish-catalog',action='store_true',help='Publish encrypted restore locator; dedicated single-writer remote only')
    args=parser.parse_args(); os.umask(0o077)
    if not os.environ.get('RCLONE_CONFIG'): raise ValueError('explicit private rclone configuration required')
    config=Path(os.environ['RCLONE_CONFIG'])
    if config.is_symlink() or config.stat().st_mode&0o077: raise ValueError('private upload configuration required')
    stop=threading.Event()
    for signum in (signal.SIGINT,signal.SIGTERM): signal.signal(signum,lambda *_:stop.set())
    state=Path(args.state_dir)
    if state.is_symlink() or not state.is_dir() or state.stat().st_mode&0o077: raise ValueError('private existing state required')
    fd=os.open(state/'.evidence-sync.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: raise ValueError('trusted evidence uploader already active') from None
        result=synchronize(state,args.remote,args.recipient_file,stop,args.interval,publisher=lambda state,remote,recipient:publish_changed(state,remote,recipient,args.publish_catalog))
    print('Trusted private evidence uploader stopped; inspect private durability cursor')
    if not result['final_checkpoint']: raise SystemExit(1)

if __name__=='__main__': main()
