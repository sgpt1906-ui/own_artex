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
    try:
        text=raw.decode('utf-8') if isinstance(raw,bytes) else raw
        # Python versions have different native JSON recursion thresholds.
        # Reject excessive nesting before constructing the object graph, while
        # ignoring escaped delimiters inside strings. json.loads still performs
        # the complete syntax validation afterward.
        depth=0;quoted=False;escaped=False
        for character in text:
            if quoted:
                if escaped:escaped=False
                elif character=='\\':escaped=True
                elif character=='"':quoted=False
            elif character=='"':quoted=True
            elif character in '[{':
                depth+=1
                if depth>64:raise ValueError('guest JSON nesting capacity')
            elif character in ']}':
                depth-=1
                if depth<0:raise ValueError('invalid guest JSON nesting')
        return json.loads(text,object_pairs_hook=_object,parse_constant=_constant)
    except (UnicodeError,RecursionError,json.JSONDecodeError):raise ValueError('invalid guest protocol JSON') from None
