#!/usr/bin/env python3
"""Actual age/rclone local-remote roundtrip; no cloud/account credentials.

This validates encryption/upload/restore machinery, NOT a Google Drive roundtrip.
"""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import uuid

from evidence_store import EvidenceStore
from evidence_checkpoint import publish
from evidence_restore import restore
from quarantine import Store


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix='artex-encrypted-evidence-') as directory:
        root=Path(directory); state=root/'state'; state.mkdir(mode=0o700)
        workspace=root/'workspace'; workspace.mkdir()
        (workspace/'fixture').write_bytes(b'HARMLESS LOCAL ENCRYPTION FIXTURE')
        samples=Store(state/'samples'); sample=samples.import_file(workspace,'fixture')
        store=EvidenceStore(state/'evidence')
        sid=store.create(str(uuid.uuid4()),'static',sample['sample_id'])['session_id']
        raw=b'HARMLESS PRIVATE EVIDENCE'
        blob=store.put_blob(sid,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
        identity=root/'identity.key'
        generated=subprocess.run(['age-keygen','-o',str(identity)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        if generated.returncode: raise ValueError('fixture identity generation failed')
        result=subprocess.run(['age-keygen','-y',str(identity)],capture_output=True,check=True,timeout=20)
        recipient=root/'recipient'; recipient.write_bytes(result.stdout); recipient.chmod(0o600)
        remote=root/'remote'; remote.mkdir()
        os.environ['RCLONE_CONFIG']=str(root/'empty-rclone.conf')
        (root/'empty-rclone.conf').write_text('')
        published=publish(state,':local:'+str(remote),recipient)
        assert store.durability()['remote_sequence']==published['sequence']
        encrypted=remote/(published['bundle_id']+'.tar.age')
        assert encrypted.exists()
        assert b'HARMLESS PRIVATE EVIDENCE' not in encrypted.read_bytes()
        archive=root/'decrypted.tar'
        result=subprocess.run(['age','-d','-i',str(identity),'-o',str(archive),str(encrypted)],
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
        if result.returncode: raise ValueError('fixture decryption failed')
        restore(archive,root/'restored')
        restored=EvidenceStore(root/'restored/evidence')
        assert restored.blob(sid,blob['blob_id'])[1].read_bytes()==raw
        restored_samples=Store(root/'restored/samples')
        assert restored_samples.item(sample['sample_id'])[0]['sha256']==sample['sha256']
        restored.db.close(); store.db.close()
        print('PASS: real age encryption, rclone verified local-remote commit, fresh restore and evidence/sample integrity')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        detail=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
        print('::error title=Encrypted harmless fixture::'+detail)
        raise SystemExit(1) from None
