#!/usr/bin/env python3
"""Explicit trusted bootstrap for the experimental analysis MCP, never automatic.

Does not change existing preflight registration, create an LLM profile or give
agents GitHub/Drive credentials. Owner-disabled/conflicting entries stay intact.
"""
try:
    from .analysis_mcp import TOOLS
except ImportError:
    from analysis_mcp import TOOLS

NAME='analysis_lab'
SPEC={'name':NAME,'transport':'stdio','command':'python3',
      'args':['-B','/app/lab/analysis_mcp.py','--config','/run/analysis/client.json'],
      'env':{},'url':'','enabled':True,'insecure':False,'timeout_seconds':60}


def register(request,token,agents=('pentest','planner','worker'),server_name=NAME):
    if server_name not in ('analysis_lab','analysis_lab_performance'):raise ValueError('fixed integration name required')
    NAME=server_name
    spec={**SPEC,'name':NAME}
    def api(method,path,body=None): return request(method,path,body,token=token,timeout=65)[1]
    matches=[row for row in api('GET','/api/mcp').get('servers',[]) if row.get('name')==NAME]
    if len(matches)>1: raise ValueError('ambiguous analysis integration')
    created=False
    if matches:
        row=matches[0]
        if not row.get('enabled'): raise ValueError('owner-disabled integration stays disabled')
        for key in ('transport','command','args','env','url','insecure'):
            default={} if key=='env' else '' if key=='url' else None
            if row.get(key,default)!=SPEC[key]: raise ValueError('conflicting integration not overwritten')
        identity=row.get('id')
    else:
        identity=api('POST','/api/mcp',dict(spec)).get('id'); created=True
    if type(identity) is not int or identity<=0: raise ValueError('invalid integration identity')
    try:
        discovered=api('POST','/api/mcp/'+str(identity)+'/refresh',{})
        names={tool.get('name') for tool in discovered.get('tools',[])}
        expected={'mcp__'+NAME+'__'+tool['name'] for tool in TOOLS}
        if names!=expected: raise ValueError('tool discovery mismatch')
    except Exception:
        if created:
            try: api('POST','/api/mcp',{**spec,'id':identity,'enabled':False})
            except Exception: pass
        raise ValueError('analysis discovery failed; no bindings added') from None
    for agent in agents:
        if agent not in ('pentest','planner','worker','binary_mobile','binary_mobile_performance'): raise ValueError('unknown target agent')
        path='/api/agents/'+agent+'/visibility'
        current=api('GET',path)
        mcps=current.get('mcp') or []; skills=current.get('skill') or []
        if not isinstance(mcps,list) or not isinstance(skills,list) or any(type(v) is not int for v in mcps) or any(not isinstance(v,str) for v in skills):
            raise ValueError('invalid existing visibility')
        desired=list(dict.fromkeys([*mcps,identity]))
        if desired!=mcps: api('PUT',path,{'mcp':desired,'skill':skills})
        verified=api('GET',path)
        if sorted(verified.get('mcp') or [])!=sorted(desired) or (verified.get('skill') or [])!=skills:
            raise ValueError('analysis binding verification failed')
    return {'registered':True,'mcp_id':identity,'tools':len(TOOLS),'unknown_file_execution':False}


def refresh_existing(request,token,server_name=NAME):
    if server_name not in ('analysis_lab','analysis_lab_performance'):raise ValueError('fixed integration name required')
    NAME=server_name
    status,listed=request('GET','/api/mcp',token=token,timeout=65)
    matches=[row for row in listed.get('servers',[]) if row.get('name')==NAME]
    if len(matches)!=1 or not matches[0].get('enabled'):
        raise ValueError('only an existing owner-enabled analysis integration may be refreshed')
    return register(request,token,agents=(),server_name=NAME)
