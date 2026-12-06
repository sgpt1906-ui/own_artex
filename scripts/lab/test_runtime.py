import unittest

from runtime_registration_test import application_port


class RuntimePortTests(unittest.TestCase):
    def info(self, bindings):
        return {'NetworkSettings':{'Ports':{'8787/tcp':bindings}}}
    def test_loopback_ephemeral_port(self):
        self.assertEqual(application_port(self.info([{'HostIp':'127.0.0.1','HostPort':'49152'}])),'49152')
    def test_missing_internal_only_binding_rejected(self):
        for info in ({}, {'NetworkSettings':{'Ports':{}}}, self.info(None), self.info([])):
            with self.assertRaises(RuntimeError): application_port(info)
    def test_public_and_invalid_ports_rejected(self):
        for entry in ({'HostIp':'0.0.0.0','HostPort':'8787'}, {'HostIp':'::','HostPort':'8787'},
                      {'HostIp':'127.0.0.1','HostPort':'0'}, {'HostIp':'127.0.0.1','HostPort':'70000'},
                      {'HostIp':'127.0.0.1','HostPort':'bad'}):
            with self.assertRaises(RuntimeError): application_port(self.info([entry]))


if __name__ == '__main__': unittest.main()
