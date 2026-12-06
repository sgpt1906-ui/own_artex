#!/usr/bin/env python3
"""Real Docker bounded-triage/quarantine proof using generated harmless bytes."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid
import zipfile

from quarantine import Store
from static_runner import IMAGE, analyze_stored, sandbox_args


def main():
    with tempfile.TemporaryDirectory(prefix='artex-static-fixture-') as directory:
        root = Path(directory)
        workspace = root/'workspace'; workspace.mkdir()
        store = Store(root/'private')
        pe = bytearray(512); pe[:2] = b'MZ'; struct.pack_into('<I',pe,0x3c,128)
        pe[128:132] = b'PE\0\0'; struct.pack_into('<HHIIIHH',pe,132,0x14c,0,0,0,0,224,0)
        struct.pack_into('<H',pe,152,0x10b)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive,'w') as output:
            output.writestr('AndroidManifest.xml',b'HARMLESS FAKE APK INVENTORY FIXTURE')
            output.writestr('classes.dex',b'dex\n035\x00')
        samples = [('fixture.exe',bytes(pe)),('fixture.apk',archive.getvalue())]
        last = None
        for name,data in samples:
            (workspace/name).write_bytes(data)
            sample = store.import_file(workspace,name)
            report = analyze_stored(store,sample['sample_id'])
            assert report['sha256'] == hashlib.sha256(data).hexdigest()
            assert report['scope']['sample_execution'] is False
            assert report['provenance']['untrusted_evidence'] is True
            saved = store.save_report(sample['sample_id'],report)
            assert saved['length'] > 0
            last = sample['sample_id']
        print('PASS: atomic private import, hash-verified isolated PE/APK-header triage and private versioned reports')
        _,path = store.item(last)
        name = 'artex-static-boundary-'+str(uuid.uuid4())
        args = sandbox_args(name,path)
        script = '''import os,socket
from pathlib import Path
assert os.getuid()!=0
assert 'ARTEX_LAB_PAT' not in os.environ
assert not Path('/run/lab/pat').exists()
assert not Path('/var/run/docker.sock').exists()
for name in ('/input/payload','/opt/triage/not-allowed'):
    try:
        with open(name,'wb') as f: f.write(b'not allowed')
    except OSError: pass
    else: raise AssertionError('write unexpectedly permitted')
s=socket.socket();s.settimeout(1)
try: s.connect(('1.1.1.1',443))
except OSError: pass
else: raise AssertionError('external network unexpectedly available')
finally: s.close()
print('PASS: static worker is non-root, read-only, network-disabled and has no broker/Docker credentials')
'''
        try:
            result = subprocess.run([*args[:-1],'--entrypoint','python',IMAGE,'-I','-c',script],
                                    capture_output=True,check=True,timeout=30)
            print(result.stdout.decode().strip())
        finally:
            subprocess.run(['docker','rm','-f',name],capture_output=True,timeout=30)


if __name__ == '__main__':
    try: main()
    except Exception:
        raise SystemExit('Static container fixture failed; private sample output withheld') from None
