#!/usr/bin/env python3
"""Dormant hosted proof candidate for the offline runtime, fixture APK only.

BUILD ONLY / UNVERIFIED. Never reads a submitted APK, PAT, Drive or tailnet
credential. An owner-gated manual workflow must provision SDK/KVM first. This is
not registered with the controller and cannot promote an execution profile.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
import uuid

from android_fixture_test import build,PACKAGE
from android_isolated_client import IsolatedAndroid,AndroidObservationUnavailable
from preflight import probe,requirements


PHASE="startup"

def main():
    global PHASE
    parser=argparse.ArgumentParser();parser.add_argument('--sdk',required=True);parser.add_argument('--java-home',required=True)
    args=parser.parse_args();os.umask(0o077)
    if os.getuid()==0:raise ValueError('ordinary hosted-runner user required')
    source=os.environ.get('GITHUB_SHA','')
    if len(source)!=40 or any(character not in '0123456789abcdef' for character in source):raise ValueError('exact workflow source required')
    with tempfile.TemporaryDirectory(prefix='artex-namespace-fixture-') as temporary:
        root=Path(temporary)
        if requirements('android-preflight',probe(root)):raise ValueError('actual fixture allocation resource requirements failed')
        code=root/'code';code.mkdir(mode=0o700)
        for name in ('android_isolated_runtime.py','guest_protocol.py','preflight.py'):
            source_path=Path(__file__).with_name(name)
            if source_path.is_symlink():raise ValueError('reviewed regular source required')
            shutil.copyfile(source_path,code/name)
        # The fixture builder has no APK path/URL parameter: only repository Java
        # and manifest sources enter this executable fixture.
        PHASE="owned-apk-build"
        apk=build().resolve();payload=root/'fixture.apk';shutil.copyfile(apk,payload);payload.chmod(0o400)
        digest=hashlib.sha256(payload.read_bytes()).hexdigest()
        policy=root/'policy.json'
        policy.write_text(json.dumps({'version':1,'enabled':True,'package':PACKAGE,'api_level':35,
            'image':'system-images;android-35;default;x86_64','payload_sha256':digest,'source_sha':source,
            # This labels the fixture exercise, NOT independent containment
            # approval. The source cannot use it to activate controller profiles.
            'boundary_review':hashlib.sha256(b'harmless-namespace-fixture-only-not-promotion').hexdigest()}));policy.chmod(0o600)
        work=root/'work';work.mkdir(mode=0o700)
        PHASE="offline-runtime-start"
        def diagnostic(value):print('::notice title=Offline runtime startup::'+json.dumps(value,sort_keys=True),flush=True)
        with IsolatedAndroid(str(Path(args.sdk).resolve()),str(work),str(code),str(policy),str(payload),str(Path(args.java_home).resolve()),startup_diagnostic=diagnostic) as runtime:
            PHASE="private-pipe-actions"
            PHASE='initial-status'
            before=runtime.call('android.status',{})
            if before.get('network_mode')!='offline-namespace' or before.get('ready') is not False:
                raise ValueError('initial namespace status mismatch')
            PHASE='owned-apk-prepare'
            prepared=runtime.call('android.prepare',{},str(uuid.uuid4()))
            if prepared.get('package')!=PACKAGE or prepared.get('installed') is not True or prepared.get('executed') is not False:
                raise ValueError('fixture installation acknowledgement mismatch')
            PHASE='owned-apk-launch'
            runtime.call('android.launch',{},str(uuid.uuid4()))
            PHASE='owned-ui-observation'
            deadline=time.monotonic()+60;observed=False
            while time.monotonic()<deadline:
                try:observation=runtime.call('android.observe',{})
                except AndroidObservationUnavailable:
                    time.sleep(2);continue
                labels=' '.join(row.get('text','') for row in observation.get('elements',[]))
                if 'ARTEX' in labels or 'Counter' in labels or 'counter' in labels:observed=True;break
                time.sleep(2)
            if not observed:raise ValueError('owned fixture UI was not observed')
            for action in ('android.screen','android.logs'):
                PHASE='owned-evidence-'+action.rsplit('.',1)[-1]
                artifact=runtime.call(action,{})
                raw=runtime.download(artifact['file_id'])
                if len(raw)!=artifact['length'] or hashlib.sha256(raw).hexdigest()!=artifact['sha256']:
                    raise ValueError('fixture evidence hash mismatch')
                if action=='android.screen' and not raw.startswith(b'\x89PNG\r\n\x1a\n'):
                    raise ValueError('fixture screenshot format mismatch')
            PHASE='owned-force-stop'
            stopped=runtime.call('android.force_stop',{},str(uuid.uuid4()))
            if stopped.get('force_stop_requested') is not True:raise ValueError('fixture force-stop acknowledgement unavailable')
        print('PASS: repository-owned fixture exercised through offline namespace pipes with UI and hash-bound screenshot/log reads; not submitted-file containment or production promotion')
        # Exercise the actual dynamic-worker executor too, including its auto
        # package decoder and chunk/hash ingress. Only fixed repository-built
        # bytes are supplied through an in-memory fixture transport; no worker
        # token, gateway, dispatched sample or admission policy is involved.
        from windows_dynamic_fixture_probe import OwnedBytesTransport
        from remote_dynamic_worker import Runtime
        transport=OwnedBytesTransport(payload.read_bytes())
        transport.profile='android-offline';transport.source_sha=source
        dynamic_root=root/'dynamic-executor';dynamic_root.mkdir(mode=0o700)
        executor=Runtime(transport,dynamic_root,{'sample':transport.sample},
                         str(Path(args.sdk).resolve()),str(Path(args.java_home).resolve()))
        try:
            for method in ('prepare','launch','observe','screen','logs','stop'):
                PHASE='dynamic-executor-'+method
                print('::notice title=Owned Android executor phase::'+method,flush=True)
                executor.execute({'operation_id':str(uuid.uuid4()),'method':'dynamic.'+method,'params':{}})
            kinds={kind for kind,raw in transport.blobs.values()}
            if not {'screenshot','log'}<=kinds or executor.launched:
                raise ValueError('owned Android executor evidence/stop contract failed')
        finally:executor.close()
        print('PASS: actual Android dynamic executor auto-decoded, installed and launched fixed benign APK bytes and published screen/log/UI evidence with stop; local transport only, not remote submitted-file or isolation proof')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        # No real authority or user sample is present in this proof candidate.
        print('::error title=Owned offline Android fixture::'+PHASE+': '+type(exc).__name__+': '+str(exc)[:160].replace('%','%25').replace('\n','%0A').replace('\r','%0D')+'; no host fallback or capability promotion performed',flush=True)
        raise SystemExit(1) from None
