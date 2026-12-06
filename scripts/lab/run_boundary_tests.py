#!/usr/bin/env python3
"""Harmless fixture-suite runner with bounded annotations for restricted log access."""
import subprocess
import sys

result=subprocess.run([sys.executable,'-m','unittest','discover','-s','scripts/lab','-p','test_*.py'],capture_output=True,text=True)
print(result.stdout,end='');print(result.stderr,end='',file=sys.stderr)
if result.returncode:
    tail=result.stderr[-3000:].replace('%','%25').replace('\r','%0D').replace('\n','%0A')
    print('::error title=Harmless boundary regressions::'+tail,flush=True)
raise SystemExit(result.returncode)
