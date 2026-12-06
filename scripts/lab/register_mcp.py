#!/usr/bin/env python3
"""Trusted authenticated bootstrap helper: register only caller-key preflight MCP.

No PAT or Drive credential handling. API transport/auth is supplied by the main
bootstrap, never by the agent. Discovery must succeed before visibility changes.
"""
NAME = 'lab_preflight'
TOOLS = {'lab_capabilities', 'lab_preflight_start', 'lab_preflight_status', 'lab_preflight_cancel'}
SPEC = {'name':NAME, 'transport':'stdio', 'command':'python3',
        'args':['-B','/app/lab/mcp_server.py','--config','/run/lab/client.json'],
        'env':{}, 'url':'', 'enabled':True, 'insecure':False, 'timeout_seconds':60}
AGENTS = ('pentest', 'planner', 'worker')


class RegistrationError(Exception):
    pass


def register(request, token):
    def api(method, path, body=None):
        return request(method, path, body, token=token, timeout=65)[1]
    servers = api('GET', '/api/mcp').get('servers', [])
    matches = [row for row in servers if row.get('name') == NAME]
    if len(matches) > 1:
        raise RegistrationError('Ambiguous lab MCP registration; manual review required')
    created = False
    if matches:
        row = matches[0]
        for key in ('transport','command','args','env','url','insecure'):
            default = {} if key == 'env' else '' if key == 'url' else None
            if row.get(key, default) != SPEC[key]:
                raise RegistrationError('Existing lab MCP differs from trusted specification; not overwritten')
        identity = row.get('id')
        if type(identity) is not int or identity <= 0:
            raise RegistrationError('Invalid lab MCP identity')
        if not row.get('enabled'):
            # An owner-disabled integration stays disabled. Do not silently
            # re-enable a restored registration merely because the flag is set.
            raise RegistrationError('Lab MCP is disabled; explicit owner review required')
    else:
        identity = api('POST', '/api/mcp', dict(SPEC)).get('id')
        created = True
        if type(identity) is not int or identity <= 0:
            raise RegistrationError('Invalid created lab MCP identity')
    try:
        result = api('POST', '/api/mcp/'+str(identity)+'/refresh', {})
        names = {item.get('name') for item in result.get('tools', [])}
        expected = {'mcp__'+NAME+'__'+name for name in TOOLS}
        if names != expected:
            raise RegistrationError('Lab MCP discovery does not match the four approved preflight tools')
    except Exception:
        # A new broken integration must not be left enabled after bootstrap.
        if created:
            try:
                api('POST', '/api/mcp', {**SPEC, 'id':identity, 'enabled':False})
            except Exception:
                pass
        raise RegistrationError('Lab MCP discovery failed; no agent bindings added') from None
    for agent in AGENTS:
        path = '/api/agents/'+agent+'/visibility'
        visibility = api('GET', path)
        current = visibility.get('mcp') or []
        skills = visibility.get('skill') or []
        if not isinstance(current, list) or any(type(value) is not int for value in current) or not isinstance(skills, list):
            raise RegistrationError('Invalid existing agent visibility')
        desired = list(dict.fromkeys([*current, identity]))
        if desired != current:
            api('PUT', path, {'mcp':desired, 'skill':skills})
        verified = api('GET', path)
        if sorted(verified.get('mcp') or []) != sorted(desired) or (verified.get('skill') or []) != skills:
            raise RegistrationError('Lab MCP binding verification failed')
    return {'registered':True, 'mcp_id':identity, 'tools':4, 'sample_execution':False}
