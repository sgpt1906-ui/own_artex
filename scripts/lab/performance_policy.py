"""Explicit owner-selected disposable-host policy; never an isolation claim.

This mode reuses existing tailnet enrollment authority at trusted bootstrap only.
Derived profile masters, not OAuth/PAT/Drive/provider credentials, reach the
allocator. Payload workers receive only a session credential. Strict admission
continues to be the default; these helpers never edit repository secrets/vars.
"""
import hashlib
import hmac
import ipaddress
import os
import re
import socket


def enabled():
    if os.environ.get('ARTEX_PERFORMANCE_MODE')!='true':return False
    repository=os.environ.get('GITHUB_REPOSITORY','')
    owner=repository.split('/')[0]
    if (repository!='sgpt1906-ui/own_artex' or (os.environ.get('GITHUB_ACTOR','').lower()!=owner.lower() and not (os.environ.get('GITHUB_ACTOR')=='github-actions[bot]' and os.environ.get('ARTEX_VERIFIED_OWNER_PARENT')=='true'))
            or not re.fullmatch('[0-9a-f]{40}',os.environ.get('GITHUB_SHA',''))):
        raise ValueError('explicit owner/current-source performance policy required')
    return True


def master(seed,profile,parent_run_id,sha):
    if (not isinstance(seed,str) or len(seed)<20 or profile not in ('android-offline','android-network','windows-host')
            or not re.fullmatch(r'[1-9][0-9]{0,19}',str(parent_run_id)) or not re.fullmatch('[0-9a-f]{40}',sha)):
        raise ValueError('trusted performance derivation context required')
    return hmac.new(seed.encode(),('artex-performance-worker-v1:'+str(parent_run_id)+':'+sha+':'+profile).encode(),hashlib.sha256).hexdigest()


def boundary(sha):
    if not re.fullmatch('[0-9a-f]{40}',sha):raise ValueError('exact source identity required')
    return hashlib.sha256(('owner-accepted-disposable-host-v1:'+sha).encode()).hexdigest()


def controller_origin(parent_run_id,status):
    if not re.fullmatch(r'[1-9][0-9]{0,19}',str(parent_run_id)):raise ValueError('parent run identity required')
    dns=status.get('Self',{}).get('DNSName','').rstrip('.')
    if not re.fullmatch(r'[a-zA-Z0-9.-]+',dns) or '.' not in dns:raise ValueError('tailnet DNS required')
    hostname='artex-p'+str(parent_run_id)+'-http.'+dns.split('.',1)[1]
    ip=ipaddress.ip_address(socket.gethostbyname(hostname))
    if ip.version!=4 or ip not in ipaddress.ip_network('100.64.0.0/10'):raise ValueError('private tailnet controller required')
    return 'http://'+str(ip)+':8793'


def verify_parent(value,parent_run_id,repository,sha):
    """Validate a bot dispatch against its running owner-initiated controller."""
    if not re.fullmatch(r'[1-9][0-9]{0,19}',str(parent_run_id)) or repository!='sgpt1906-ui/own_artex':
        raise ValueError('fixed parent identity required')
    if (not isinstance(value,dict) or value.get('id')!=int(parent_run_id)
            or value.get('head_sha')!=sha or value.get('status')!='in_progress'
            or value.get('event')!='workflow_dispatch'
            or value.get('actor',{}).get('login','').lower()!=repository.split('/')[0].lower()
            or value.get('path') not in ('.github/workflows/run-artex.yml','.github/workflows/lab-performance-e2e.yml')
            or value.get('repository',{}).get('full_name')!=repository):
        raise ValueError('running exact-source owner parent required')
    return True
