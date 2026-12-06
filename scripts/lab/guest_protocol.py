"""Strict bounded JSON frames from untrusted guest/worker transports."""
import json


def _object(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError('duplicate guest protocol key')
        value[key]=item
    return value


def _constant(_):raise ValueError('nonfinite guest protocol value')


def decode(raw,maximum=1024*1024):
    if not isinstance(raw,(bytes,str)) or len(raw)>maximum:raise ValueError('guest frame capacity')
    try:return json.loads(raw,object_pairs_hook=_object,parse_constant=_constant)
    except (UnicodeError,RecursionError,json.JSONDecodeError):raise ValueError('invalid guest protocol JSON') from None
