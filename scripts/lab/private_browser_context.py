"""Run-scoped owned-browser coordination. Trusted bootstrap only, never guest code."""
import hashlib
import hmac
import ipaddress
import os
import subprocess
import uuid

PORT=8799

def context():
    seed=os.environ.pop('LAB_BROWSER_BOOTSTRAP_SEED','')
    run=os.environ.get('GITHUB_RUN_ID','');attempt=os.environ.get('GITHUB_RUN_ATTEMPT','')
    if len(seed)<20 or not run.isdecimal() or not attempt.isdecimal():raise ValueError('trusted run context required')
    def derive(role):return hmac.new(seed.encode(),('owned-private-browser-v1:'+run+':'+attempt+':'+role).encode(),hashlib.sha256).digest()
    return {'password':derive('password').hex(),'session_id':str(uuid.UUID(bytes=derive('session')[:16],version=4)),
            'task_id':str(uuid.UUID(bytes=derive('task')[:16],version=4)), 'host':'artex-bh-'+run+'-'+attempt}

def tailnet_ipv4(raw):
    value=str(ipaddress.IPv4Address(raw))
    if ipaddress.IPv4Address(value) not in ipaddress.ip_network('100.64.0.0/10'):raise ValueError('private tailnet IPv4 required')
    return value

def own_ip():
    return tailnet_ipv4(subprocess.run(['tailscale','ip','-4'],capture_output=True,check=True,timeout=15).stdout.decode().strip())
