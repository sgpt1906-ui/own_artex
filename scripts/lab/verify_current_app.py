#!/usr/bin/env python3
"""Verify packaged MCP source without bind mounts or runtime credentials."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

FILES=('client.py','mcp_server.py','analysis_mcp.py','quarantine.py')
def verify(image):
    if not re.fullmatch(r'[a-z0-9][a-z0-9._/:@-]{0,199}',image):raise ValueError('fixed image identity required')
    probe="import hashlib,json,pathlib,sys;sys.path.insert(0,'/app/lab');import analysis_mcp;print(json.dumps({'files':{name:hashlib.sha256((pathlib.Path('/app/lab')/name).read_bytes()).hexdigest() for name in "+repr(FILES)+"},'tools':len(analysis_mcp.TOOLS)}))"
    result=subprocess.run(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--entrypoint','python3',image,'-I','-B','-c',probe],capture_output=True,check=True,timeout=60)
    if len(result.stdout)>8192:raise ValueError('bounded packaged source proof required')
    value=json.loads(result.stdout)
    expected={name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in FILES}
    if value.get('files')!=expected:raise ValueError('packaged MCP source differs from current checkout')
    from analysis_mcp import TOOLS
    if value.get('tools')!=len(TOOLS):raise ValueError('packaged tool catalog differs')
    print('::notice title=Current-source application package::'+json.dumps({'source_hashes_match':True,'mcp_catalog_matches':True,'bind_mounts_used':False,'tools':len(TOOLS)},sort_keys=True))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--image',required=True);args=parser.parse_args()
    try:verify(args.image)
    except Exception as exc:
        print('::error title=Current-source application package::Packaged source verification failed ('+type(exc).__name__+'); private details withheld')
        raise SystemExit(1)
