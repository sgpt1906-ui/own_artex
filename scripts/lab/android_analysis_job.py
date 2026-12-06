#!/usr/bin/env python3
"""Trusted hosted-job supervisor for an explicitly reviewed offline APK run.

No controller API registration, workflow dispatch, credential retrieval, shell
interface or host execution fallback. Shares only the private journal with the
controller so incremental evidence is discoverable while this job runs. The
operator supplies reviewed runtime policy and fixed SDK/source directories.
Policy admission is NOT independent containment attestation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import threading
import time
import uuid

from android_evidence_bridge import AndroidEvidenceBridge
from android_isolated_client import IsolatedAndroid
from android_isolated_runtime import package_name
from analysis_findings import Findings
from evidence_store import EvidenceStore
from preflight import probe, requirements
from quarantine import Store, opaque


def identity(sid, label):
    return str(uuid.UUID(bytes=hashlib.sha256((sid + ':android-job-v1:' + label).encode()).digest()[:16], version=4))


def policy(path, expected_source):
    path = Path(path)
    info = path.lstat()
    if not path.is_absolute() or any(parent.is_symlink() for parent in (path,*path.parents)) or not path.is_file() or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > 8192:
        raise ValueError('private owned bounded runtime policy required')
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as source:
        opened=os.fstat(source.fileno())
        raw=source.read(8193)
    if (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino) or len(raw)>8192:
        raise ValueError('runtime policy changed or exceeded capacity')
    value = json.loads(raw)
    expected = {'version', 'enabled', 'package', 'api_level', 'image', 'payload_sha256', 'source_sha', 'boundary_review'}
    if not isinstance(value, dict) or set(value) != expected or value['version'] != 1 or value['enabled'] is not True:
        raise ValueError('exact explicitly enabled runtime policy required')
    package_name(value['package'])
    if not re.fullmatch('[0-9a-f]{40}', expected_source) or value['source_sha'] != expected_source:
        raise ValueError('exact trusted job source required')
    for name in ('payload_sha256', 'boundary_review'):
        if not isinstance(value[name], str) or not re.fullmatch('[0-9a-f]{64}', value[name]):
            raise ValueError('fixed payload and review identities required')
    if type(value['api_level']) is not int or not 29 <= value['api_level'] <= 36 or value['image'] != 'system-images;android-' + str(value['api_level']) + ';default;x86_64':
        raise ValueError('fixed reviewed no-Google emulator image required')
    return value


def event(store, sid, kind, body):
    # Internal supervisor event, not permission to widen worker event kinds.
    with store.lock, store.db:
        return store._event(sid, kind, body)


def run(args, stop):
    import fcntl
    import stat
    sid=opaque(args.session_id)
    state=Path(args.state_dir)
    if not state.is_absolute() or any(path.is_symlink() for path in (state,*state.parents)):
        raise ValueError('fixed private state required')
    descriptor=os.open(state/('.android-job-'+sid+'.lock'),os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError('private session supervisor lock required')
        fcntl.flock(descriptor,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return _run(args,stop)
    finally:
        os.close(descriptor)


def _run(args, stop):
    if os.getuid() == 0:
        raise ValueError('unprivileged runtime supervisor required')
    sid = opaque(args.session_id)
    sample_id = opaque(args.sample_id)
    task_id = opaque(args.task_id)
    if type(args.rounds) is not int or not 1 <= args.rounds <= 60 or type(args.interval) is not int or not 1 <= args.interval <= 60:
        raise ValueError('bounded observation schedule required')
    configuration = policy(args.policy, os.environ.get('GITHUB_SHA', ''))
    state = Path(args.state_dir)
    if not state.is_absolute() or any(path.is_symlink() for path in (state, *state.parents)):
        raise ValueError('fixed private analysis state required')
    # Capacity admission precedes opening the quarantined executable payload.
    if requirements('android-preflight', probe(state)):
        raise ValueError('actual job resource requirements not met')
    samples = Store(state / 'samples')
    metadata, payload = samples.item(sample_id)
    if metadata['sha256'] != configuration['payload_sha256']:
        raise ValueError('runtime policy does not identify selected sample')
    work = Path(args.work)
    if not work.is_absolute() or any(path.is_symlink() for path in (work,*work.parents)):
        raise ValueError('fixed private runtime workspace required')
    store = EvidenceStore(state / 'evidence')
    runtime = None
    findings = Findings(store)
    try:
        with store.lock:
            existing = store.db.execute('SELECT task_id,sample_id,profile FROM sessions WHERE id=?', (sid,)).fetchone()
        if existing:
            if existing != (task_id, sample_id, 'android-offline'):
                raise ValueError('trusted session identity conflict')
            # A restarted job may not recreate an emulator to repeat earlier
            # side effects. Mark abandoned in-flight work explicitly instead of
            # leaving a misleading active badge forever.
            current = store.session(sid)
            if current['state'] in ('requested', 'starting', 'ready', 'active', 'draining'):
                with store.lock, store.db:
                    store.db.execute("UPDATE operations SET state='ambiguous',updated=? WHERE session=? AND state='running'",
                                     (int(time.time()), sid))
                current = store.transition(sid, 'failed' if current['state']=='requested' else 'lost', current['revision'])
                event(store, sid, 'runtime.resume_blocked', {'automatic_replay': False, 'cleanup_confirmed': False})
                findings.put(sid, identity(sid, 'recovery-limitation'), {
                    'category':'limitation','certainty':'unverified',
                    'title':'Previous runtime job requires reconciliation',
                    'detail':'A supervisor restart found unfinished state. No emulator or action was recreated. '
                             'In-flight actions are ambiguous; cleanup and remote durability are not established.',
                    'blob_ids':[],'operation_ids':[]})
            report = findings.report(sid, identity(sid, 'report'))
            return {'session_id': sid, 'state': current['state'], 'resumed_execution': False,
                    'report_id':report['report_id'],'report_blob_id':report['blob_id'],
                    'full_analysis_complete':False}
        if work.exists():
            raise ValueError('fresh private runtime workspace required for new execution')
        session = store.create(task_id, 'android-offline', sample_id, session_id=sid)
        session = store.transition(sid, 'starting', session['revision'])
        event(store, sid, 'runtime.policy_admitted', {
            'profile': 'android-offline', 'sample_sha256': metadata['sha256'],
            'source_sha': configuration['source_sha'], 'boundary_review': configuration['boundary_review'],
            'containment_verified': False, 'network_mode': 'offline-namespace'})
        work.mkdir(mode=0o700)
        try:
            runtime = IsolatedAndroid(args.sdk, str(work), args.code, args.policy, str(payload), args.java_home)
            bridge = AndroidEvidenceBridge(store, sid, runtime)
            if stop.is_set():
                raise InterruptedError('stop requested')
            prepared = bridge.execute(identity(sid, 'prepare'), 'android.prepare', {})
            if prepared['state'] != 'succeeded':
                raise ValueError('preparation not confirmed; no replay')
            session = store.transition(sid, 'ready', store.session(sid)['revision'])
            launched = bridge.execute(identity(sid, 'launch'), 'android.launch', {})
            if launched['state'] != 'succeeded':
                raise ValueError('launch exchange not confirmed; no replay')
            session = store.transition(sid, 'active', session['revision'])
            observed = []
            for index in range(args.rounds):
                if stop.is_set() or store.session(sid)['state'] != 'active':
                    break
                for method in ('android.observe', 'android.screen', 'android.logs'):
                    result = bridge.execute(identity(sid, str(index) + ':' + method), method, {})
                    if result['state'] == 'ambiguous':
                        raise ValueError('observation exchange ambiguous; runtime stopped')
                    if result['state'] == 'succeeded':
                        observed.append(result['operation_id'])
                if index + 1 < args.rounds:
                    stop.wait(args.interval)
            if store.session(sid)['state'] == 'active':
                stopped = bridge.execute(identity(sid, 'force-stop'), 'android.force_stop', {})
                if stopped['state'] != 'succeeded':
                    raise ValueError('stop exchange not confirmed; no replay')
                session = store.session(sid)
                session = store.transition(sid, 'draining', session['revision'])
                store.transition(sid, 'finished', session['revision'])
            if observed:
                findings.put(sid, identity(sid, 'observation-finding'), {
                    'category': 'behavior', 'certainty': 'observed',
                    'title': 'Offline Android runtime returned indexed observations',
                    'detail': 'Successful observation exchanges returned private indexed evidence. '
                              'Read the screenshots, UI trees and filtered logs for actual content. '
                              'A launch request alone is not proof of useful application behavior; '
                              'no maliciousness or containment verdict is established.',
                    'blob_ids': [], 'operation_ids': observed[:32]})
        except Exception:
            session = store.session(sid)
            if session['state'] not in ('finished', 'failed', 'cancelled', 'lost'):
                store.transition(sid, 'lost' if stop.is_set() else 'failed', session['revision'])
            event(store, sid, 'runtime.interrupted', {'automatic_replay': False, 'cleanup_confirmed': False})
        finally:
            if runtime is not None:
                try:
                    runtime.close()
                    event(store, sid, 'runtime.supervisor_closed', {'containment_verified': False, 'guest_cleanup_attested': False})
                except Exception:
                    # Preserve partial evidence/report even when the supervisor
                    # cannot confirm its own teardown. Never label cleanup done.
                    event(store, sid, 'runtime.supervisor_close_failed', {'cleanup_confirmed': False})
                    session = store.session(sid)
                    if session['state'] not in ('finished', 'failed', 'cancelled', 'lost'):
                        store.transition(sid, 'lost', session['revision'])
        findings.put(sid, identity(sid, 'scope-finding'), {
            'category': 'limitation', 'certainty': 'unverified',
            'title': 'Offline dynamic scope and cleanup limitations',
            'detail': 'This run uses a no-network emulator namespace with fixed pipe actions. '
                      'No independent containment attestation, internet behavior, Google services, '
                      'full code coverage, benign/malicious verdict or remote checkpoint commitment '
                      'is established. Partial outcomes and missing observations remain limitations.',
            'blob_ids': [], 'operation_ids': []})
        report = findings.report(sid, identity(sid, 'report'))
        return {'session_id': sid, 'state': store.session(sid)['state'],
                'report_id': report['report_id'], 'report_blob_id': report['blob_id'],
                'full_analysis_complete': False}
    finally:
        store.db.close()


def main():
    parser = argparse.ArgumentParser()
    for name in ('state-dir', 'session-id', 'task-id', 'sample-id', 'sdk', 'java-home', 'code', 'policy', 'work'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--rounds', type=int, default=6)
    parser.add_argument('--interval', type=int, default=5)
    args = parser.parse_args()
    os.umask(0o077)
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    result = run(args, stop)
    print(json.dumps(result, sort_keys=True))
    return 0 if result['state'] == 'finished' else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        raise SystemExit('Trusted Android job rejected or interrupted; private details withheld; no execution fallback') from None
