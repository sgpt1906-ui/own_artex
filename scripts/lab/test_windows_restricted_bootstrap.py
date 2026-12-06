"""Portable ordering/signature contracts; hosted Windows remains authoritative."""
from contextlib import ExitStack
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import windows_restricted_worker as worker


class Handle:
    def __init__(self,name,events):self.name=name;self.events=events
    def Close(self):self.events.append('close:'+self.name)


class TokenBootstrapContracts(unittest.TestCase):
    def run_probe(self,fail_assignment=False):
        events=[]
        handles={name:Handle(name,events) for name in ('original','restricted','job','process','thread')}
        def create_job(attributes,name):
            self.assertIsNone(attributes);self.assertEqual(name,'')
            events.append('job');return handles['job']
        def create_process(*args):
            self.assertFalse(args[5]);self.assertEqual(args[6],3)
            self.assertEqual(args[7]['PATHEXT'],'.COM;.EXE;.BAT;.CMD')
            self.assertNotIn('ARTEX_LAB_PAT',args[7]);self.assertNotIn('SECRET_SENTINEL',args[2])
            self.assertIn('windows_restricted_probe.py',args[2]);self.assertNotIn('--config',args[2])
            events.append('create-suspended');return handles['process'],handles['thread'],1,2
        def assign(*args):
            events.append('assign')
            if fail_assignment:raise OSError('injected assignment failure')
        modules={
            'win32api':SimpleNamespace(GetCurrentProcess=lambda:1),
            'win32con':SimpleNamespace(TOKEN_ALL_ACCESS=99,GENERIC_ALL=0x10000000,CREATE_SUSPENDED=1,CREATE_UNICODE_ENVIRONMENT=2,WAIT_OBJECT_0=0),
            'win32event':SimpleNamespace(WaitForSingleObject=lambda *args:0),
            'win32job':SimpleNamespace(CreateJobObject=create_job,JobObjectExtendedLimitInformation=9,JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE=8192,
                QueryInformationJobObject=lambda *args:{'BasicLimitInformation':{'LimitFlags':0}},
                SetInformationJobObject=lambda *args:events.append('limits'),AssignProcessToJobObject=assign),
            'win32process':SimpleNamespace(STARTUPINFO=SimpleNamespace,CreateProcessAsUser=create_process,
                ResumeThread=lambda *args:events.append('resume'),GetExitCodeProcess=lambda *args:0,
                TerminateProcess=lambda *args:events.append('terminate')),
            'win32security':SimpleNamespace(OpenProcessToken=lambda *args:handles['original'],CreateRestrictedToken=lambda *args:handles['restricted'],
                ConvertStringSidToSid=lambda sid:sid,TokenIntegrityLevel=25,TokenElevation=20,TokenUser=1,TokenDefaultDacl=6,
                ACL=lambda:SimpleNamespace(AddAccessAllowedAce=lambda *args:events.append('private-ace')),ACL_REVISION=2,
                SetTokenInformation=lambda *args:events.append('medium'),
                GetTokenInformation=lambda token,kind:('S-1-16-8192',32) if kind==25 else ('S-1-5-21-1',0) if kind==1 else 0,ConvertSidToStringSid=lambda sid:sid),
        }
        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules,modules))
            stack.enter_context(patch.object(worker,'os',SimpleNamespace(name='nt',environ={'SystemRoot':'C:\\Windows','ARTEX_LAB_PAT':'SECRET_SENTINEL'})))
            if fail_assignment:
                with self.assertRaises(OSError):worker.launch(self_check=True)
            else:self.assertEqual(worker.launch(self_check=True),0)
        return events
    def test_job_uses_unicode_name_and_precedes_child_resume(self):
        events=self.run_probe()
        self.assertLess(events.index('create-suspended'),events.index('assign'))
        self.assertLess(events.index('assign'),events.index('resume'))
        self.assertLess(events.index('close:job'),events.index('close:process'))
    def test_failed_assignment_never_resumes_child_and_closes_job(self):
        events=self.run_probe(True)
        self.assertNotIn('resume',events);self.assertIn('close:job',events);self.assertIn('close:process',events)

if __name__=='__main__':unittest.main()
