#!/usr/bin/env python3
"""Time-bounded harmless malformed-header robustness probe, not malware analysis.

Reports aggregate counters only. Synthetic bytes never leave temporary storage.
"""
import argparse
import io
import json
import random
import struct
import tempfile
import time
from pathlib import Path
import zipfile

from static_worker import analyze


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds',type=int,default=60)
    parser.add_argument('--report',required=True)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 3600: parser.error('seconds must be 1..3600')
    rng = random.Random(1906)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive,'w') as output:
        output.writestr('AndroidManifest.xml',b'HARMLESS INVENTORY FIXTURE')
        output.writestr('classes.dex',b'HARMLESS NO EXECUTION')
    pe = bytearray(512); pe[:2] = b'MZ'; struct.pack_into('<I',pe,0x3c,128)
    pe[128:132] = b'PE\0\0'; struct.pack_into('<HHIIIHH',pe,132,0x8664,0,0,0,0,240,0)
    struct.pack_into('<H',pe,152,0x20b)
    seeds = [bytes(pe),archive.getvalue(),b'PK\x05\x06'+bytes(18),b'MZ'+bytes(128),b'HARMLESS TEXT ONLY']
    start = time.monotonic(); cases = failures = 0; maximum = 0
    with tempfile.TemporaryDirectory(prefix='artex-header-fuzz-') as root:
        path = Path(root)/'payload'
        while time.monotonic()-start < args.seconds:
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1,16)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            if rng.randrange(4)==0: data = data[:rng.randrange(len(data)+1)]
            if rng.randrange(8)==0: data.extend(rng.randbytes(rng.randrange(65536)))
            path.write_bytes(data)
            before = time.monotonic()
            try:
                result = analyze(path)
                assert result['length'] == len(data)
                assert result['scope']['sample_execution'] is False
                assert len(json.dumps(result)) <= 2*1024**2
            except Exception:
                failures += 1
            maximum = max(maximum,time.monotonic()-before)
            cases += 1
    report = {'synthetic_only':True,'sample_execution':False,'seconds':round(time.monotonic()-start,2),
              'cases':cases,'failures':failures,'maximum_case_seconds':round(maximum,4)}
    destination = Path(args.report); destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))
    if failures: raise SystemExit(1)


if __name__ == '__main__': main()
