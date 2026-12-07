#!/usr/bin/env python3
"""Trusted shutdown journal/revocation and once-only known-run cancellation.

BUILD ONLY / UNVERIFIED. Stop caller/controller/host consumers first. This is not
an API tool. Revocation and local state reservation precede remote cancellation;
an uncertain request is never repeated automatically. It cannot attest cleanup.
"""
import argparse
import json
from concurrent.futures import ThreadPoolExecutor,as_completed
from pathlib import Path
import time

from analysis_scheduler import policy_file as fixture_policy
from broker import GitHub,Rejected,read_secret
from evidence_store import EvidenceStore
from static_scheduler import policy_file as static_policy
from dynamic_scheduler import policy_file as dynamic_policy


def reserve(store):
    pending=[];incomplete=False
    with store.lock,store.db:
        tables={row[0] for row in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        now=int(time.time())
        # Keys are revoked even when Actions is unavailable. A later restore
        # cannot silently re-enable these existing scopes.
        store.db.execute('UPDATE worker_keys SET revoked=1')
        if 'tool_worker_keys' in tables:store.db.execute('UPDATE tool_worker_keys SET revoked=1')
        if 'dynamic_worker_keys' in tables:store.db.execute('UPDATE dynamic_worker_keys SET revoked=1')
        rows=store.db.execute("SELECT id FROM sessions WHERE state NOT IN ('finished','failed','cancelled')").fetchall()
        affected={row[0] for row in rows}
        if 'static_tool_jobs' in tables:
            affected.update(row[0] for row in store.db.execute("SELECT DISTINCT session FROM static_tool_jobs WHERE state IN ('queued','allocated','running','ambiguous','cancel_requested')"))
        if 'analysis_plans' in tables:
            affected.update(row[0] for row in store.db.execute("SELECT DISTINCT session FROM analysis_plans WHERE state NOT IN ('finished','failed','cancelled','lost')"))
        for (sid,) in rows:
            store.db.execute("UPDATE sessions SET state='cancelled',revision=revision+1,updated=? WHERE id=?",(now,sid))
        for sid in sorted(affected):
            store._event(sid,'shutdown.stop_requested',{'credentials_revoked':True,'cleanup_confirmed':False})
        store.db.execute("UPDATE operations SET state='cancelled',updated=? WHERE state='queued'",(now,))
        store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE state='running'",(now,))
        if 'static_tool_jobs' in tables:
            store.db.execute("UPDATE static_tool_jobs SET state='cancelled',updated=? WHERE state='queued'",(now,))
            store.db.execute("UPDATE static_tool_jobs SET state='cancel_requested',updated=? WHERE state IN ('allocated','running','ambiguous')",(now,))
        if 'analysis_plans' in tables:
            store.db.execute("UPDATE analysis_plans SET state='cancelled',revision=revision+1,updated=?,reason='trusted shutdown; cleanup not confirmed' WHERE state NOT IN ('finished','failed','cancelled','lost')",(now,))
        if 'trusted_services' in tables:store.db.execute('UPDATE trusted_services SET enabled=0')
        for table,key,service in (('allocations','session','fixture-allocator'),('tool_allocations','job','static-allocator'),('dynamic_allocations','session','dynamic-allocator')):
            if table not in tables:continue
            columns={row[1] for row in store.db.execute('PRAGMA table_info('+table+')')}
            if 'cancel_state' not in columns:store.db.execute('ALTER TABLE '+table+" ADD COLUMN cancel_state TEXT NOT NULL DEFAULT 'none'")
            # Bounded cancellation fanout, not a submission/concurrency limit.
            rows=store.db.execute('SELECT '+key+",run_id,cancel_state,state FROM "+table+" WHERE state NOT IN ('completed','rejected') ORDER BY updated LIMIT 101").fetchall()
            if len(rows)>100:incomplete=True
            for identity,run_id,cancel_state,state in rows[:100]:
                if state=='restored_blocked':continue  # Old authority is never reconstructed.
                if run_id is None:
                    # A response-lost dispatch may exist. No guessed run ID,
                    # broadened search or redispatch is allowed during teardown.
                    incomplete=True;continue
                if type(run_id) is not int or run_id<1:incomplete=True;continue
                if cancel_state!='none':
                    if cancel_state!='accepted':incomplete=True
                    continue
                changed=store.db.execute('UPDATE '+table+" SET cancel_state='requesting' WHERE "+key+"=? AND cancel_state='none'",(identity,)).rowcount
                if changed==1:pending.append((table,key,identity,run_id,service))
    return pending,incomplete


def cancel_one(runtime,item):
    table,key,identity,run_id,service=item;root=runtime/service
    # Root-owned runtime parent; owner-only files were materialized by trusted
    # bootstrap. Existing policy readers reject symlinks and broad permissions.
    loader=dynamic_policy if service=='dynamic-allocator' else fixture_policy if service=='fixture-allocator' else static_policy
    policy=loader(root/'policy.json');github=GitHub(policy['repository'],policy['ref'],read_secret(root/'pat'))
    outcome='accepted'
    try:github.cancel(run_id)
    except Rejected:outcome='rejected'
    except Exception:outcome='uncertain'
    return item,outcome


def quiesce(runtime,state):
    runtime,state=Path(runtime),Path(state)
    if not runtime.is_absolute() or any(p.is_symlink() for p in (runtime,*runtime.parents)):raise ValueError('fixed private runtime required')
    store=EvidenceStore(state/'evidence')
    try:
        # Revocation is committed separately so an event-capacity or journal
        # mutation failure cannot roll active credentials back into validity.
        with store.lock,store.db:
            store.db.execute('UPDATE worker_keys SET revoked=1')
            tables={row[0] for row in store.db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'tool_worker_keys' in tables:store.db.execute('UPDATE tool_worker_keys SET revoked=1')
            if 'dynamic_worker_keys' in tables:store.db.execute('UPDATE dynamic_worker_keys SET revoked=1')
            if 'trusted_services' in tables:store.db.execute('UPDATE trusted_services SET enabled=0')
        pending,incomplete=reserve(store)
        # Independent API requests share neither credentials nor HTTP connections.
        # No future retries are scheduled for rejected/uncertain cancellations.
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures={pool.submit(cancel_one,runtime,item):item for item in pending}
            for future in as_completed(futures):
                item=futures[future]
                try:_,outcome=future.result()
                except Exception:outcome='uncertain'
                table,key,identity,run_id,service=item
                with store.lock,store.db:
                    store.db.execute('UPDATE '+table+' SET cancel_state=?,updated=? WHERE '+key+'=?',(outcome,int(time.time()),identity))
                    if table in ('allocations','dynamic_allocations'):sid=identity
                    else:
                        row=store.db.execute('SELECT session FROM static_tool_jobs WHERE id=?',(identity,)).fetchone();sid=row[0] if row else None
                    if sid:store._event(sid,'shutdown.remote_cancel_'+outcome,{'cleanup_confirmed':False,'automatic_retry':False})
                if outcome!='accepted':incomplete=True
        return not incomplete
    finally:store.db.close()


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--runtime-dir',required=True);parser.add_argument('--state-dir',required=True)
    args=parser.parse_args();complete=quiesce(args.runtime_dir,args.state_dir)
    print('Local analysis authority revoked; remote cancellation requests recorded, cleanup not attested' if complete else 'Local authority revoked; remote lifecycle unresolved, retain private state')
    return 0 if complete else 1

if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as exc:
        text=str(exc).lower()
        print('::error title=Private analysis quiesce::'+json.dumps({'category':type(exc).__name__,'errno':getattr(exc,'errno',None),'missing_table':'no such table' in text,'missing_column':'no such column' in text,'permission_error':'permission denied' in text,'sqlite_open_error':'unable to open' in text},sort_keys=True))
        raise SystemExit('Analysis quiesce incomplete; preserve private state and do not infer cleanup') from None
