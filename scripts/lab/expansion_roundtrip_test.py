#!/usr/bin/env python3
"""Real encryption/local-remote integration, including incremental recipient rotation."""
import hashlib
import io
import os
import json
import tarfile
from pathlib import Path
import subprocess
import tempfile
import uuid

from evidence_store import EvidenceStore
from evidence_incremental import publish,fetch_restore
from evidence_roundtrip_test import main as full_roundtrip
from quarantine import Store


def identity(root,name):
    private=root/(name+'.key');public=root/(name+'.recipient')
    subprocess.run(['age-keygen','-o',str(private)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
    public.write_bytes(subprocess.run(['age-keygen','-y',str(private)],check=True,capture_output=True,timeout=20).stdout)
    public.chmod(0o600);private.chmod(0o600)
    return private,public


def main():
    os.umask(0o077)
    # Diagnostics are deliberately confined to disposable local-remote tests.
    # Never enable external-tool stderr in a real cloud/credentialed publisher.
    import evidence_checkpoint,evidence_incremental,evidence_catalog
    original=evidence_checkpoint.command
    def diagnosed(args,timeout=300):
        try:return original(args,timeout)
        except ValueError:
            if args[0]=='rclone':
                retry=subprocess.run(args,capture_output=True,timeout=min(timeout,30))
                detail=('rclone '+args[1]+': '+retry.stderr.decode(errors='replace')[-500:]).replace('%','%25').replace('\r','%0D').replace('\n','%0A')
                print('::error title=Local fixture tool diagnostic::'+detail,flush=True)
            raise
    evidence_checkpoint.command=evidence_incremental.command=evidence_catalog.command=diagnosed
    full_roundtrip()
    with tempfile.TemporaryDirectory(prefix='artex-incremental-proof-') as directory:
        root=Path(directory);state=root/'state';state.mkdir(mode=0o700);workspace=root/'workspace';workspace.mkdir()
        (workspace/'fixture').write_bytes(b'HARMLESS INCREMENTAL FIXTURE')
        sample=Store(state/'samples').import_file(workspace,'fixture');store=EvidenceStore(state/'evidence')
        sid=store.create(str(uuid.uuid4()),'static',sample['sample_id'])['session_id'];raw=b'PRIVATE INCREMENTAL FIXTURE EVIDENCE'
        blob=store.put_blob(sid,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        first_key,first_recipient=identity(root,'first');second_key,second_recipient=identity(root,'second')
        remote=root/'remote';remote.mkdir();config=root/'rclone.conf';config.write_text('');config.chmod(0o600)
        os.environ['RCLONE_CONFIG']=str(config);target=':local:'+str(remote)
        first=publish(state,target,first_recipient);second=publish(state,target,first_recipient)
        assert first['objects_uploaded']>0 and second['objects_uploaded']==0 and second['objects_reused']>0
        destination=root/'restored-first';fetch_restore(target,first_key,destination)
        restored=EvidenceStore(destination/'evidence')
        try:assert restored.blob(sid,blob['blob_id'])[1].read_bytes()==raw
        finally:restored.db.close()
        rotated=publish(state,target,second_recipient)
        assert rotated['objects_uploaded']>0 and rotated['objects_reused']==0
        fetch_restore(target,second_key,root/'restored-second')
        try:fetch_restore(target,first_key,root/'must-not-restore')
        except Exception:pass
        else:raise ValueError('old identity unexpectedly decrypted new locator')
        assert not (root/'must-not-restore').exists()
        for encrypted in remote.rglob('*.age'):assert raw not in encrypted.read_bytes()
        from analysis_export import export
        exported=root/'session-export.age'
        result=export(state,sid,first_recipient,exported)
        assert result['encrypted'] is True and raw not in exported.read_bytes()
        decrypted=root/'export.tar'
        subprocess.run(['age','-d','-i',str(first_key),'-o',str(decrypted),str(exported)],check=True,capture_output=True,timeout=30)
        with tarfile.open(decrypted,'r:') as archive:
            manifest=json.load(archive.extractfile('manifest.json'))
            assert manifest['session']['session_id']==sid and len(manifest['objects'])==1
            assert archive.extractfile(manifest['objects'][0]['path']).read()==raw
            assert not any('sqlite' in name or 'payload' in name for name in archive.getnames())
        wrong=subprocess.run(['age','-d','-i',str(second_key),str(exported)],capture_output=True,timeout=30)
        assert wrong.returncode!=0 and not wrong.stdout
        print('PASS: real age-encrypted single-session export, exact indexed evidence, no raw database/payload, wrong-key rejection; no remote delivery implied')
        store.db.close()
        print('PASS: incremental encrypted objects, reuse, fresh restore, independent recipient namespace and old-key rejection; local remote, not Drive')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        # This verification uses generated bytes and disposable local keys only.
        # Surface a bounded diagnostic in annotations when raw Actions logs are
        # inaccessible. Do not copy this error reporting to credentialed jobs.
        import traceback
        frames=traceback.extract_tb(exc.__traceback__)
        location=frames[-1] if frames else None
        detail=type(exc).__name__+': '+str(exc)[:300]
        if location:detail+=' at '+Path(location.filename).name+':'+str(location.lineno)
        detail=detail.replace('%','%25').replace('\r','%0D').replace('\n','%0A')
        print('::error title=Disposable local encryption regression::'+detail,flush=True)
        raise SystemExit(1) from None
