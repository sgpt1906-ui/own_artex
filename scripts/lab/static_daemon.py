#!/usr/bin/env python3
"""Trusted host static-only queue consumer; never runs inside the ARTEX app.

Requires local Docker access. This is host authority, not a containment boundary
against the host operator. The sandbox worker itself gets only one payload mount.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import time
import signal
import threading

from evidence_store import EvidenceStore
from quarantine import Store
from static_runner import analyze_stored
from trusted_services import Lease


def process_one(root,cancel=None):
    root=Path(root)
    evidence=EvidenceStore(root/'evidence')
    samples=Store(root/'samples')
    # Do not filter the newest UI page: older queued work otherwise starves
    # permanently once more than 100 newer sessions exist. Claim the oldest
    # eligible row directly; revision CAS below still arbitrates consumers.
    with evidence.lock:
        row=evidence.db.execute("SELECT id FROM sessions WHERE profile='static' AND state='requested' ORDER BY created,id LIMIT 1").fetchone()
    if not row:
        evidence.db.close(); return False
    sid=row[0];session=evidence.session(sid)
    # Revision compare-and-swap prevents two consumers claiming the same row.
    try: session=evidence.transition(sid,'starting',session['revision'])
    except ValueError:
        evidence.db.close(); return True
    phase='restricted_worker'
    try:
        if not session['sample_id']: raise ValueError('static session requires sample')
        report=analyze_stored(samples,session['sample_id'],cancel=cancel)
        if cancel is not None and cancel.is_set():raise ValueError('trusted static service stopping')
        session=evidence.transition(sid,'ready',session['revision'])
        session=evidence.transition(sid,'active',session['revision'])
        phase='save_report'
        saved=samples.save_report(session['sample_id'],report)
        raw=json.dumps(report,sort_keys=True,allow_nan=False).encode()
        blob=evidence.put_blob(sid,'report',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        evidence.event(sid,'report',{'report':saved,'evidence':blob,'static_only':True,'full_analysis_complete':False})
        session=evidence.transition(sid,'draining',session['revision'])
        evidence.transition(sid,'finished',session['revision'])
    except Exception as exc:
        # Never overwrite an operator cancellation or replay an ambiguous action.
        current=evidence.session(sid)
        if current['state'] not in ('cancelled','failed','finished'):
            evidence.event(sid,'warning',{'message':'Static worker failed or session changed; partial evidence may exist','failure_phase':phase,'failure_category':type(exc).__name__})
            evidence.transition(sid,'lost' if cancel is not None and cancel.is_set() else 'failed',current['revision'])
    finally: evidence.db.close()
    return True


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--state-dir',required=True)
    parser.add_argument('--once',action='store_true')
    args=parser.parse_args(); os.umask(0o077)
    stop=threading.Event()
    for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda *_:stop.set())
    health=EvidenceStore(Path(args.state_dir)/'evidence')
    try:
        with Lease(health,'static-base',['bounded-static-triage']):
            while not stop.is_set():
                process_one(args.state_dir,cancel=stop)
                if args.once: break
                stop.wait(2)
    finally:health.db.close()

if __name__=='__main__': main()
