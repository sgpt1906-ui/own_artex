"""Deterministic summary of recorded dynamic actions, never a malware verdict.

Only committed controller rows are summarized. Worker observations, screenshots
and files remain untrusted; neither a token nor a hash proves honest collection.
No actions, allocations or uploaded-file parsing occur during report assembly.
"""
import json

from quarantine import opaque


def assemble(controller,plan):
    from analysis_plans import derived
    sid=opaque(plan['session_id']);store=controller.evidence
    if plan['profile'] not in ('android-offline','android-network','windows-host'):
        raise ValueError('submitted dynamic plan required')
    with store.lock:
        rows=store.db.execute('SELECT id,method,state,result FROM operations WHERE session=? ORDER BY created,rowid LIMIT 1001',(sid,)).fetchall()
    for identity,method,state,raw in rows[:1000]:
        if state!='succeeded':continue
        result=json.loads(raw) if raw else {}
        evidence=result.get('evidence',[])
        blobs=[]
        for artifact in evidence:
            metadata,_=store.blob(sid,opaque(artifact['blob_id']))
            if any(metadata[key]!=artifact.get(key) for key in ('kind','sha256','length')):
                raise ValueError('recorded dynamic evidence identity mismatch')
            blobs.append(metadata['blob_id'])
        if len(blobs)>32:raise ValueError('bounded dynamic finding sources required')
        controller.findings.put(sid,derived(plan['plan_id'],'dynamic-action:'+identity),{
            'category':'behavior','certainty':'observed',
            'title':'Worker-reported action completed: '+method,
            'detail':'The controller recorded a succeeded acknowledgement for this fixed action. '
                     'This establishes only the recorded worker assertion and linked artifact identities, '
                     'not independent proof of payload behavior, absence of tampering, containment, '
                     'or successful cleanup. Inspect the linked private operation result and artifacts.',
            'blob_ids':blobs,'operation_ids':[identity]})
    limits=('Windows payloads run directly on a disposable GitHub-hosted Windows machine under a filtered ordinary-user token. '
            'This is not a VM or malware sandbox. Same-account host tampering, evidence manipulation and lateral access '
            'must be considered; scoped authority and a job object do not establish malware isolation.'
            if plan['profile']=='windows-host' else
            ('The Android path uses a network-enabled emulator on a disposable hosted allocation with no Google image. Host/provider network limits apply. ' if plan['profile']=='android-network' else 'The Android path requests an offline emulator filesystem/network namespace with no Google image. ')+
            'A completed action does not establish exhaustive APK behavior or independent evidence collection; '
            'hostile emulator/SDK escape and evidence manipulation are not ruled out.')
    controller.findings.put(sid,derived(plan['plan_id'],'dynamic-scope'),{
        'category':'limitation','certainty':'unverified','title':'Submitted-file dynamic scope and trust limits',
        'detail':limits+' The fixed baseline is prepare, launch, bounded observation, screenshot, logs and stop, with bounded workspace-file collection on Windows. '
                 'It is not exhaustive path exploration, full-network analysis or a malicious/benign verdict. '
                 'Operation interruption is never replayed automatically. Process stop does not prove descendant cleanup '
                 'or remote evidence durability.'+(' Operation inventory is truncated.' if len(rows)>1000 else ''),
        'blob_ids':[],'operation_ids':[]})
