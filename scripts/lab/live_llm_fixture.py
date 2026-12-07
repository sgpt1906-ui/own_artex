"""Opt-in real model → private MCP → evidence-linked finding/report fixture.

Uses only fixed generated observations in a disposable ARTEX database. The
provider key stays in trusted-host/app configuration, never the controller or
sample worker. No user evidence, Drive, PAT, deployment or submitted execution.
"""
import json
import os
from pathlib import Path
import time
import uuid

from runtime_registration_test import command


PHASE="admission"

def github_inference_probe(key,profile):
    """One tiny trusted probe; no retries, tool actions, transcripts or secrets out."""
    import urllib.request,urllib.error
    request=urllib.request.Request('https://models.github.ai/inference/chat/completions',
        json.dumps({'model':profile['model'],'messages':[{'role':'user','content':'Reply with OWNED_PROVIDER_READY only.'}],'max_tokens':32,'stream':False}).encode(),
        {'Authorization':'Bearer '+key,'Content-Type':'application/json'},method='POST')
    status=0;raw=b''
    try:
        with urllib.request.urlopen(request,timeout=30) as response:
            status=response.status;raw=response.read(16384)
    except urllib.error.HTTPError as exc:
        status=exc.code;raw=exc.read(16384)
    except (OSError,ValueError):pass
    text=raw.decode(errors='replace').lower()
    try:parsed=json.loads(raw)
    except (ValueError,UnicodeError):parsed={}
    if not isinstance(parsed,dict):parsed={}
    choices=parsed.get('choices',[])
    if not isinstance(choices,list):choices=[]
    print('::notice title=Owned GitHub provider probe::'+json.dumps({
        'body_bytes':len(raw),'has_error_envelope':'error' in parsed or 'errors' in parsed,
        'chat_choices':len(choices),'content_present':any(isinstance(choice,dict) and isinstance(choice.get('message'),dict) and bool(choice['message'].get('content')) for choice in choices),
        'rate_limit_envelope':any(marker in text for marker in ('rate limit','rate_limit','ratelimit','too many requests')),
        'http_status':status,'tiny_inference_ready':status==200 and 'owned_provider_ready' in text,
        'daily_quota':any(marker in text for marker in ('per day','daily','86400')),
        'minute_quota':any(marker in text for marker in ('per minute','tokensperminute','requestsperminute')),
        'request_token_limit':any(marker in text for marker in ('tokens per request','too many tokens','max_input_tokens')),
        'model_access':any(marker in text for marker in ('permission','not authorized','access denied'))},sort_keys=True))


def exercise(bootstrap,auth,app,controller):
    global PHASE
    PHASE="provider-profile"
    use_github=os.environ.get('ARTEX_LIVE_PROVIDER')=='github-models'
    key=os.environ.pop('GITHUB_MODELS_TOKEN' if use_github else 'NUMES_API_KEY','').strip()
    if not key:raise ValueError('configured provider key required for explicit live fixture')
    profile=json.loads((Path(__file__).parents[2]/('config/github-models-profile.json' if use_github else 'config/numes-optimized-profile.json')).read_text())
    profile.update({'name':'Disposable owned-evidence live fixture','max_tokens':2048,
                    'rate_per_second':1,'rate_per_minute':6 if use_github else 2,
                    'retry':{'connect':{'attempts':2,'interval_ms':65000},'empty':{'attempts':1,'interval_ms':0},'stream':{'attempts':1,'interval_ms':0}}})
    if use_github:profile['streaming']=False
    # Pinned Norma v0.4.13 doStream retries establishment errors only, before
    # consuming assistant/tool stream data. Empty/stream retries stay disabled.
    # Respect free-provider pressure instead of rapidly replaying whole turns.
    if use_github:github_inference_probe(key,profile)
    pid=int(bootstrap.upsert_profile(auth,profile,key,activate=True));del key
    # Use the owner's existing configured failover profiles, exactly as normal
    # ARTEX does, rather than retrying a rate-limited turn under a new identity.
    extra=os.environ.pop('EXTRA_API_KEYS_JSON','').strip()
    if len(extra)>65536:raise ValueError('bounded configured provider pool required')
    entries=json.loads(extra) if extra and not use_github else []
    if not isinstance(entries,list) or len(entries)>32:raise ValueError('configured provider pool shape')
    for index,item in enumerate(entries):
        if isinstance(item,str):item={'api_key':item}
        if not isinstance(item,dict):raise ValueError('configured backup profile shape')
        backup_key=item.get('api_key','')
        if not isinstance(backup_key,str) or not backup_key.strip():continue
        backup=dict(profile);backup['name']='Owned evidence fixture backup '+str(index+1)
        for name in ('base_url','model','format','reasoning_effort'):
            if name in item:
                if not isinstance(item[name],str):raise ValueError('configured backup profile field')
                backup[name]=item[name]
        backup['priority']=max(1,90-index)
        bootstrap.upsert_profile(auth,backup,backup_key.strip(),activate=False)
    del entries,extra
    bootstrap.request('PUT','/api/settings',{'llm_pool_enabled':not use_github,'llm_pool_bind_fallback':not use_github,'web_search_enabled':False},token=auth)
    if use_github:
        # Narrow disposable fixture, not the owner's managed prompt. Avoid
        # wasting a free provider's small request quota on unrelated playbooks.
        bootstrap.request('PUT','/api/agents/binary_mobile/prompt',{'template':'You are the owned evidence verification agent. Use only analysis_evidence and analysis_finalize through SearchExtraTools and ExecuteExtraTool. Read the specified private blob, accurately describe its synthetic content, persist one evidence-linked finding and its report using the exact supplied IDs. No shell, targets, planning, allocation, containment or completeness claims. Never replay uncertain actions.','note':'Disposable compact free-provider fixture only'},token=auth)
    bootstrap.request('PUT','/api/agents/binary_mobile/config',{'interactive_shell':False,'web_search':False,'max_turns':12,'run_seconds':360},token=auth)
    seed='''import json,uuid,hashlib,io
from evidence_store import EvidenceStore
store=EvidenceStore('/state/evidence')
sid=store.create(str(uuid.uuid4()),'static')['session_id']
raw=b'Owned synthetic observation: fixture counter equals 2. This is generated text, not an EXE/APK execution observation.'
blob=store.put_blob(sid,'log',io.BytesIO(raw),len(raw),hashlib.sha256(raw).hexdigest())
print(json.dumps({'session_id':sid,'blob_id':blob['blob_id']}))
store.db.close()
'''
    PHASE='seed-owned-evidence'
    seeded=json.loads(command('docker','exec','-i',controller,'python3','-B','-',input=seed.encode()).stdout)
    sid=seeded['session_id'];blob=seeded['blob_id'];finding=str(uuid.uuid4());report=str(uuid.uuid4())
    PHASE='conversation-create'
    _,conversation=bootstrap.request('POST','/api/conversations',{'agent_key':'binary_mobile','title':'Owned evidence integration fixture','llm_profile_id':pid,'target_gate':False},token=auth)
    cid=conversation['id']
    prompt=(f'Complete one owned synthetic-evidence integration exercise, not malware analysis. Existing session UUID {sid}; known log blob UUID {blob}. '
            f'Use SearchExtraTools once to obtain ONLY analysis_evidence and analysis_finalize schemas together. Read the specified blob using analysis_evidence, then call analysis_finalize. Do not call capabilities or status: this narrowly scoped exercise tests only real evidence reading and report persistence, not readiness or allocation. Provider requests are rate-limited. Do not create a session, plan, worker, shell, network target or recipe. '
            f'Then call analysis_finalize ONCE for this session with finding_id {finding}, report_id {report}, category static_indicator and certainty observed in its body, '
            f'body with exactly category, certainty, title, detail, blob_ids, operation_ids. Use a bounded title and detail, blob_ids containing only {blob}, operation_ids empty. State accurately that the blob is synthetic text reporting a counter of 2, NOT proof of executable behavior. '
            'analysis_finalize must persist the finding and report together through its ordered idempotent path; do not spend another turn on a separate report call. Finish with the limitations: no EXE/APK execution, no containment proof, no remote durability proof. '
            'Use only the dedicated private analysis tools. Preserve the supplied immutable IDs on any tool retry.')
    # Non-idempotent ingress happens once. No network-error or timeout replay.
    PHASE='turn-submit-once'
    code,_=bootstrap.request('POST',f'/api/conversations/{cid}/messages',{'message':prompt},token=auth,timeout=30)
    if code!=202:raise ValueError('live fixture turn not accepted')
    PHASE='wait-turn-completion'
    deadline=time.monotonic()+390;finished=False
    while time.monotonic()<deadline:
        _,messages=bootstrap.request('GET',f'/api/conversations/{cid}/messages?since=0',token=auth,timeout=15)
        if messages.get('running') is False:finished=True;break
        time.sleep(2)
    if not finished:raise ValueError('live fixture deadline; no resend attempted')
    # The list API deliberately omits detail. Fetch only this disposable
    # conversation's error detail for classification; never publish raw text.
    for item in messages.get('items',[]):
        if isinstance(item,dict) and item.get('kind')!='user' and type(item.get('seq')) is int:
            _,detail=bootstrap.request('GET',f"/api/conversations/{cid}/messages/{item['seq']}",token=auth,timeout=15)
            item['fixture_private_detail']=detail
    transcript=json.dumps(messages).lower()
    print('::notice title=Owned model turn diagnosis::'+json.dumps({
        'activity_kinds':{kind:sum(1 for item in messages.get('items',[]) if isinstance(item,dict) and item.get('kind')==kind) for kind in ('user','text','error','result','tool_use','tool_result','assistant','warning')},
        'terminal_empty':any(isinstance(item,dict) and item.get('kind')=='result' and not item.get('summary','').strip() for item in messages.get('items',[])),
        'model_input_tokens':sum(item.get('input_tokens') or 0 for item in messages.get('items',[]) if isinstance(item,dict)),
        'model_output_tokens':sum(item.get('output_tokens') or 0 for item in messages.get('items',[]) if isinstance(item,dict)),
        'terminal_budget':any(marker in transcript for marker in ('max_turns','max turns','budget','step limit','turn limit','deadline','timed out','stopped')),
        'terminal_empty_response':any(marker in transcript for marker in ('empty response','no response','no content','empty completion')),
        'provider_missing':any(marker in transcript for marker in ('no llm','no profile','no model','not configured','no api key','no available')),
        'provider_auth_error_code':any(marker in transcript for marker in ('401','403','400','413','429')),
        'error_activities':sum(1 for item in messages.get('items',[]) if isinstance(item,dict) and (item.get('is_error') or item.get('kind')=='error')),
        'provider_auth_error':any(marker in transcript for marker in ('unauthorized','invalid api key','http 401','status 401')),
        'provider_rate_limit':any(marker in transcript for marker in ('rate limit','too many requests','http 429','status 429')),
        'provider_model_error':any(marker in transcript for marker in ('model not found','model_not_found','no endpoints')),
        'provider_context_error':any(marker in transcript for marker in ('context length','context window','tokens per request','too many tokens','request too large','max_input_tokens')),
        'provider_entitlement_error':any(marker in transcript for marker in ('status 403','http 403','models permission','not authorized','permission denied','access denied')),
        'provider_request_error':any(marker in transcript for marker in ('status 400','http 400','status 413','status 422')),
        'provider_transport_error':any(marker in transcript for marker in ('connection refused','context deadline','tls handshake timeout','unexpected eof')),
        'mentions_finding_tool':'analysis_finding_put' in transcript,'mentions_report_tool':'analysis_report' in transcript,
        'has_activities':bool(messages.get('items'))},sort_keys=True))
    # Count actual activity tool outcomes; mentions in the prompt/transcript
    # are not tool-call proof. Release only allowlisted names and booleans.
    allowed=('analysis_capabilities','lab_status','analysis_evidence','analysis_finding_put','analysis_report','analysis_finalize','ExecuteExtraTool','SearchExtraTools')
    outcomes={name:{'calls':0,'results':0,'errors':0} for name in allowed}
    for item in messages.get('items',[]):
        if not isinstance(item,dict):continue
        name=item.get('tool','')
        if not isinstance(name,str):continue
        name=name.split('__')[-1]
        if name not in outcomes:continue
        if item.get('kind')=='tool_use':outcomes[name]['calls']+=1
        elif item.get('kind')=='tool_result':
            outcomes[name]['results']+=1
            if item.get('is_error') is True:outcomes[name]['errors']+=1
    print('::notice title=Owned model actual tool outcomes::'+json.dumps(outcomes,sort_keys=True))
    PHASE='verify-persisted-model-artifacts'
    verify=f'''import json,hashlib
from evidence_store import EvidenceStore
store=EvidenceStore('/state/evidence')
sid={sid!r};blob={blob!r};fid={finding!r};rid={report!r}
row=store.db.execute('SELECT body FROM analysis_findings WHERE id=? AND session=?',(fid,sid)).fetchone()
assert row,'model did not persist the requested finding'
body=json.loads(row[0]);assert blob in body['blob_ids'] and body['certainty']=='observed'
row=store.db.execute('SELECT blob FROM analysis_reports WHERE id=? AND session=?',(rid,sid)).fetchone()
assert row,'model did not persist the requested report'
meta,path=store.blob(sid,row[0]);raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==meta['sha256']
report=json.loads(raw);assert any(item['finding_id']==fid for item in report['findings'])
assert report['scope']['full_analysis_complete'] is False
store.db.close()
print('PASS: real configured model persisted same-session evidence-linked finding and immutable report through private tools; generated text only, not sample execution or autonomous allocation')
'''
    try:result=command('docker','exec','-i',controller,'python3','-B','-',input=verify.encode())
    except Exception as exc:
        stderr=getattr(exc,'stderr',b'').decode(errors='ignore')
        print('::notice title=Owned model artifact diagnosis::'+json.dumps({
            'finding_absent':'model did not persist the requested finding' in stderr,
            'report_absent':'model did not persist the requested report' in stderr,
            'assertion_failed':'AssertionError' in stderr},sort_keys=True))
        raise
    print(result.stdout.decode().strip())
