import json
import unittest
from check_dispatch import matching_runs, request_api
from check_access import AccessError, REPOSITORY


class Response:
    def __init__(self, status, data=b''):
        self.status, self.data = status, data
    def read(self, limit): return self.data[:limit]
    def __enter__(self): return self
    def __exit__(self, *args): pass


class Opener:
    def __init__(self, response): self.response = response
    def open(self, request, timeout):
        self.request = request
        return self.response


class DispatchTests(unittest.TestCase):
    def test_fixed_host_and_post(self):
        opener = Opener(Response(204))
        request_api('dummy', '/actions/workflows/lab-preflight.yml/dispatches',
                    {'ref': 'main'}, opener)
        self.assertEqual(opener.request.get_method(), 'POST')
        self.assertEqual(opener.request.full_url, 'https://api.github.com/repos/' + REPOSITORY + '/actions/workflows/lab-preflight.yml/dispatches')
        self.assertEqual(json.loads(opener.request.data), {'ref': 'main'})

    def test_reject_unexpected_status(self):
        with self.assertRaises(AccessError):
            request_api('dummy', '/fixed', {}, Opener(Response(200)))

    def test_reject_invalid_json(self):
        with self.assertRaises(AccessError):
            request_api('dummy', '/fixed', opener=Opener(Response(200, b'not json')))

    def test_run_correlation(self):
        run = {'display_title': 'Lab preflight session', 'event': 'workflow_dispatch',
               'head_branch': 'main', 'head_sha': 'sha',
               'path': '.github/workflows/lab-preflight.yml', 'actor': {'login': 'sgpt1906-ui'}}
        self.assertEqual(matching_runs([run], 'session', 'sha'), [run])
        for key in run:
            wrong = dict(run, **{key: {} if key == 'actor' else 'wrong'})
            self.assertEqual(matching_runs([wrong], 'session', 'sha'), [])


if __name__ == '__main__': unittest.main()
