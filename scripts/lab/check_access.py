#!/usr/bin/env python3
"""Trusted workflow-only, read-only check of the saved lab PAT.

Never prints credentials, user identity, request/response bodies, or headers.
Does not create content, dispatch workflows, or claim write permission was tested.
"""
import json
import os
import urllib.error
import urllib.request

REPOSITORY = 'sgpt1906-ui/Artex-Lab'


class AccessError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def check(token, opener=None):
    if not isinstance(token, str) or not 32 <= len(token) <= 4096 or any(c.isspace() for c in token):
        raise AccessError('ARTEX_LAB_PAT is missing or invalid')
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    def get(suffix):
        request = urllib.request.Request('https://api.github.com/repos/'+REPOSITORY+suffix,
            headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json',
                     'X-GitHub-Api-Version':'2022-11-28','User-Agent':'artex-lab-access-check'})
        try:
            with opener.open(request,timeout=20) as response:
                raw=response.read(262145)
                if response.status!=200 or len(raw)>262144:
                    raise AccessError('Unexpected GitHub access-check response')
                return json.loads(raw)
        except (OSError, ValueError, urllib.error.URLError):
            raise AccessError('GitHub access check failed; verify repository selection, token expiry and Actions permission') from None
    repository=get('')
    if not isinstance(repository,dict) or repository.get('full_name','').lower()!=REPOSITORY.lower() or repository.get('private') is not False:
        raise AccessError('Expected public lab repository not confirmed')
    workflows=get('/actions/workflows?per_page=1')
    if not isinstance(workflows,dict) or type(workflows.get('total_count')) is not int:
        raise AccessError('Actions read access not confirmed')
    return {'repository_access':True,'public_repository':True,'actions_read':True,
            'workflow_count':workflows['total_count'],'dispatch_tested':False,
            'actions_write_verified':False}


def main():
    token=os.environ.pop('ARTEX_LAB_PAT','')
    try:
        result=check(token)
    except AccessError as exc:
        # Every AccessError message is a fixed string defined in this file.
        raise SystemExit(str(exc)) from None
    print(json.dumps(result,sort_keys=True))
    if result['workflow_count']==0:
        print('::notice title=Lab setup::Credential read check passed; lab repository still needs its initial reviewed workflow. Dispatch/write permission is not yet tested.')


if __name__=='__main__': main()
