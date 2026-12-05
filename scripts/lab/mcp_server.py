#!/usr/bin/env python3
"""Minimal stdio MCP adapter exposing only the preflight broker's narrow API.

No network-listening socket; no PAT; no sample execution tools. All stdout is
JSON-RPC. Configure as a stdio MCP server only after broker isolation validation.
"""
import argparse
import json
import sys

from client import Client, ClientError

TOOLS = [
    {'name':'lab_capabilities','description':'Report actual lab availability. Initially harmless preflight only, not sample execution.',
     'inputSchema':{'type':'object','properties':{},'additionalProperties':False}},
    {'name':'lab_preflight_start','description':'Start a harmless machine capability probe, NOT a Windows/Android execution lab.',
     'inputSchema':{'type':'object','properties':{'profile':{'type':'string','enum':['android-preflight','windows-preflight']}},
                    'required':['profile'],'additionalProperties':False}},
    {'name':'lab_preflight_status','description':'Correlate and read the owned preflight workflow status. Readiness is not implied by dispatch acceptance.',
     'inputSchema':{'type':'object','properties':{'session_id':{'type':'string'}},'required':['session_id'],'additionalProperties':False}},
    {'name':'lab_preflight_cancel','description':'Request cancellation of a correlated owned preflight run only.',
     'inputSchema':{'type':'object','properties':{'session_id':{'type':'string'}},'required':['session_id'],'additionalProperties':False}},
]


def handle(request, client):
    if not isinstance(request,dict) or request.get('jsonrpc')!='2.0':
        return {'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'Invalid request'}}
    if 'id' not in request:
        return None
    identity=request['id']
    if not isinstance(identity,(str,int)) or isinstance(identity,bool):
        return {'jsonrpc':'2.0','id':None,'error':{'code':-32600,'message':'Invalid request ID'}}
    def reply(result): return {'jsonrpc':'2.0','id':identity,'result':result}
    method=request.get('method')
    if method=='initialize':
        return reply({'protocolVersion':'2024-11-05','capabilities':{'tools':{}},
                      'serverInfo':{'name':'artex-lab-preflight','version':'0.1.0'}})
    if method=='ping': return reply({})
    if method=='tools/list': return reply({'tools':TOOLS})
    if method!='tools/call':
        return {'jsonrpc':'2.0','id':identity,'error':{'code':-32601,'message':'Method not found'}}
    params=request.get('params',{})
    try:
        if not isinstance(params,dict) or set(params)-{'name','arguments'}:
            raise ClientError('invalid tool call')
        name=params.get('name')
        arguments=params.get('arguments',{})
        if not isinstance(arguments,dict): raise ClientError('invalid arguments')
        if name=='lab_capabilities' and not arguments:
            result=client.capabilities()
        elif name=='lab_preflight_start' and set(arguments)=={'profile'}:
            result=client.start(arguments['profile'])
        elif name=='lab_preflight_status' and set(arguments)=={'session_id'}:
            result=client.status(arguments['session_id'])
        elif name=='lab_preflight_cancel' and set(arguments)=={'session_id'}:
            result=client.cancel(arguments['session_id'])
        else:
            raise ClientError('tool or arguments unavailable')
        return reply({'content':[{'type':'text','text':json.dumps(result)}],'isError':False})
    except (ClientError,TypeError,ValueError):
        return reply({'content':[{'type':'text','text':'Lab operation unavailable or rejected; no sample execution performed.'}],'isError':True})


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config',required=True)
    args=parser.parse_args()
    try:
        client=Client(args.config)
    except Exception:
        raise SystemExit('Lab MCP configuration unavailable (details withheld)') from None
    while True:
        line=sys.stdin.buffer.readline(65537)
        if not line: break
        if len(line)>65536:
            # Fail closed; do not parse the remaining tail as another request.
            raise SystemExit('MCP request exceeds message limit')
        try:
            request=json.loads(line)
            result=handle(request,client)
        except (ValueError,UnicodeError,RecursionError):
            result={'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'Parse error'}}
        if result is not None:
            print(json.dumps(result),flush=True)


if __name__=='__main__': main()
