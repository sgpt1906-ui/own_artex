#!/usr/bin/env python3
"""Deterministic generated-fixture mutation test, not coverage-guided fuzzing.

Does not ingest or execute submitted samples. Tests bounded static output,
hash/length identity and JSON serialization; passing is not a parser safety proof.
"""
import hashlib,io,json,os,pathlib,random,resource,struct,sys,tempfile,time,zipfile
import argparse
arguments=argparse.ArgumentParser()
arguments.add_argument('--seconds',type=float,default=15)
arguments.add_argument('--seed',type=int,default=6062026)
args=arguments.parse_args()
if not 0<args.seconds<=1800:raise SystemExit('Choose a test duration from 0 to 1800 seconds')
from static_worker import analyze
from toolbox_container_test import fixture_pe
rng=random.Random(args.seed)
seeds=[fixture_pe(),b'\x7fELF'+b'\0'*508,b'dex\n035\0'+b'\0'*504,b'PK\x03\x04'+b'\0'*508,b'MZ'+b'\0'*510]
for name in ['AndroidManifest.xml','classes.dex','lib/x86_64/test.so']:
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z:z.writestr(name,b'\0'*128)
    seeds.append(b.getvalue())
end=time.monotonic()+args.seconds
count=0;slow=0;maximum=0;started=time.monotonic()
with tempfile.TemporaryDirectory(prefix='artex-generated-parser-fuzz-') as directory:
    path=pathlib.Path(directory)/'fixture'
    while time.monotonic()<end:
        raw=bytearray(rng.choice(seeds))
        for _ in range(rng.randrange(1,18)):
            if not raw:break
            pos=rng.randrange(len(raw));width=rng.choice([1,2,4,8])
            raw[pos:min(pos+width,len(raw))]=rng.randbytes(min(width,len(raw)-pos))
        if rng.random()<0.2:raw=raw[:rng.randrange(len(raw)+1)]
        if rng.random()<0.1:raw.extend(rng.randbytes(rng.randrange(16384)))
        path.write_bytes(raw);tick=time.monotonic()
        try:
            value=analyze(path)
            assert value['sha256']==hashlib.sha256(raw).hexdigest()
            assert value['length']==len(raw) and value['scope']['sample_execution'] is False
            assert len(value['strings'])<=100
            json.dumps(value,allow_nan=False)
        except Exception:
            raise
        duration=time.monotonic()-tick;maximum=max(maximum,duration);slow+=duration>1;count+=1
        if count%100000==0:print(json.dumps({'generated_cases':count,'seconds':round(time.monotonic()-started,2),'max_case_seconds':round(maximum,4),'slow':slow}),flush=True)
        time.sleep(.001)
print(json.dumps({'generated_cases':count,'seconds':round(time.monotonic()-started,2),'max_case_seconds':round(maximum,4),'slow':slow,'peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'result':'pass'}),flush=True)
