#!/usr/bin/env python3
"""Real encryption/local-remote integration, including incremental recipient rotation."""
import hashlib
import io
import os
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
    os.umask(0o077);full_roundtrip()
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
        store.db.close()
        print('PASS: incremental encrypted objects, reuse, fresh restore, independent recipient namespace and old-key rejection; local remote, not Drive')

if __name__=='__main__':main()
