#!/usr/bin/env python3
"""One bounded read-only Actions run-list snapshot per allocator tick.

A missing/old run never authorizes redispatch. This is an efficiency helper,
not a user-controlled workflow selector, cached readiness claim or admission cap.
"""
WORKFLOWS=frozenset(('lab-allocated-android.yml','lab-allocated-static.yml','lab-dynamic-android.yml','lab-dynamic-windows.yml'))


def recent(github,workflow):
    if workflow not in WORKFLOWS:raise ValueError('fixed allocation workflow required')
    status,result=github._request('GET','/actions/workflows/'+workflow+'/runs?event=workflow_dispatch&per_page=100')
    if status!=200 or not isinstance(result,dict):raise ValueError('private Actions lifecycle unavailable')
    runs=result.get('workflow_runs')
    if not isinstance(runs,list) or len(runs)>100:raise ValueError('bounded Actions run inventory required')
    return runs
