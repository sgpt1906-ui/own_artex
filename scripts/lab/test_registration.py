import copy
import unittest

from register_mcp import AGENTS, NAME, SPEC, TOOLS, RegistrationError, register


class FakeAPI:
    def __init__(self):
        self.servers = []
        self.visibility = {agent:{'mcp':[7], 'skill':['existing']} for agent in AGENTS}
        self.calls = []
        self.discovery = {'tools':[{'name':'mcp__'+NAME+'__'+name} for name in TOOLS]}
    def __call__(self, method, path, body=None, token=None, timeout=None):
        self.calls.append((method,path,copy.deepcopy(body)))
        assert token == 'dummy-admin'
        if path == '/api/mcp':
            if method == 'GET': return 200, {'servers':copy.deepcopy(self.servers)}
            row = {**copy.deepcopy(body), 'id':body.get('id',11)}
            self.servers = [row]
            return 200, {'id':row['id']}
        if path.endswith('/refresh'): return 200, self.discovery
        agent = path.split('/')[3]
        if method == 'PUT': self.visibility[agent] = copy.deepcopy(body)
        return 200, copy.deepcopy(self.visibility[agent])


class RegistrationTests(unittest.TestCase):
    def test_register_discover_and_bind_preserves_existing(self):
        api = FakeAPI()
        result = register(api, 'dummy-admin')
        self.assertFalse(result['sample_execution'])
        self.assertEqual(api.servers[0]['env'], {})
        for agent in AGENTS:
            self.assertEqual(api.visibility[agent], {'mcp':[7,11], 'skill':['existing']})

    def test_idempotent_no_extra_write(self):
        api = FakeAPI()
        register(api, 'dummy-admin')
        api.calls.clear()
        register(api, 'dummy-admin')
        self.assertFalse(any(method in ('PUT',) or (method == 'POST' and path == '/api/mcp')
                             for method,path,_ in api.calls))

    def test_conflict_not_overwritten(self):
        for changed in ({'env':{'TOKEN':'not-allowed'}}, {'args':['different']}, {'enabled':False}, {'command':'sh'}):
            api = FakeAPI()
            api.servers = [{**SPEC, 'id':11, **changed}]
            with self.assertRaises(RegistrationError): register(api, 'dummy-admin')
            self.assertFalse(any(method != 'GET' for method,_,_ in api.calls))

    def test_duplicate_name_rejected(self):
        api = FakeAPI()
        api.servers = [{**SPEC,'id':11}, {**SPEC,'id':12}]
        with self.assertRaises(RegistrationError): register(api, 'dummy-admin')

    def test_bad_discovery_disables_new_registration_without_binding(self):
        api = FakeAPI()
        api.discovery = {'tools':[{'name':'shell'}]}
        with self.assertRaises(RegistrationError): register(api, 'dummy-admin')
        self.assertFalse(api.servers[0]['enabled'])
        self.assertFalse(any(method == 'PUT' for method,_,_ in api.calls))

    def test_invalid_existing_visibility_rejected(self):
        api = FakeAPI()
        api.visibility['pentest']['mcp'] = ['not-an-id']
        with self.assertRaises(RegistrationError): register(api, 'dummy-admin')


if __name__ == '__main__': unittest.main()
