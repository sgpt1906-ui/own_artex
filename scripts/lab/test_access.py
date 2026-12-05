import contextlib
import io
import json
import unittest

from check_access import AccessError, NoRedirect, REPOSITORY, check

class Response:
    status=200
    def __init__(self,value): self.raw=json.dumps(value).encode()
    def read(self,length): return self.raw[:length]
    def __enter__(self): return self
    def __exit__(self,*args): pass

class Opener:
    def __init__(self,values): self.values=list(values);self.requests=[]
    def open(self,request,timeout):
        self.requests.append(request)
        return Response(self.values.pop(0))

class AccessTests(unittest.TestCase):
    def test_read_only_fixed_repository(self):
        opener=Opener([{'full_name':REPOSITORY,'private':False},{'total_count':0}])
        result=check('DUMMY_ONLY_'+'x'*40,opener)
        self.assertTrue(result['actions_read'])
        self.assertFalse(result['dispatch_tested'])
        self.assertFalse(result['actions_write_verified'])
        self.assertEqual(len(opener.requests),2)
        self.assertTrue(all(request.get_method()=='GET' for request in opener.requests))
        self.assertTrue(all(request.full_url.startswith('https://api.github.com/repos/'+REPOSITORY) for request in opener.requests))
    def test_missing_token_does_not_request(self):
        opener=Opener([])
        for token in ('','short','DUMMY TOKEN '+'x'*40):
            with self.assertRaises(AccessError): check(token,opener)
        self.assertEqual(opener.requests,[])
    def test_wrong_or_private_repository_rejected(self):
        for repo in ({'full_name':'other/repo','private':False},{'full_name':REPOSITORY,'private':True}):
            with self.assertRaises(AccessError): check('DUMMY_ONLY_'+'x'*40,Opener([repo]))
    def test_bad_actions_shape(self):
        with self.assertRaises(AccessError):
            check('DUMMY_ONLY_'+'x'*40,Opener([{'full_name':REPOSITORY,'private':False},{'message':'PRIVATE UPSTREAM'}]))
    def test_no_redirect(self):
        self.assertIsNone(NoRedirect().redirect_request())

if __name__=='__main__': unittest.main()
