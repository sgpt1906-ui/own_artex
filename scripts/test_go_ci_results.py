"""No Go execution: contract checks for CI failure-identity streaming."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('go_ci_results',Path(__file__).with_name('go-ci-results.py'))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class Child:
    def __init__(self,raw,code):self.stdout=io.BytesIO(raw);self.code=code
    def __enter__(self):return self
    def __exit__(self,*args):return False
    def wait(self):return self.code
    def kill(self):pass

class Output(io.StringIO):
    def __init__(self):super().__init__();self.buffer=io.BytesIO()

class StreamingContracts(unittest.TestCase):
    def invoke(self,raw,code):
        output=Output()
        with patch.object(module.sys,'argv',['wrapper','test','-json','./pkg']),patch.object(module.subprocess,'Popen',return_value=Child(raw,code)) as spawn,contextlib.redirect_stdout(output):
            result=module.main()
        self.assertEqual(spawn.call_args.args[0],['go','test','-json','./pkg'])
        return result,output.getvalue(),output.buffer.getvalue()
    def test_success_is_not_promoted_or_retried(self):
        code,text,raw=self.invoke(b'{"Action":"output","Output":"test output\\n"}\n',0)
        self.assertEqual(code,0);self.assertEqual(text,'test output\n');self.assertEqual(raw,b'')
    def test_failure_preserves_exit_and_safe_identity(self):
        code,text,_=self.invoke(b'{"Action":"fail","Package":"example.org/pkg","Test":"TestOne/sub"}\n',7)
        self.assertEqual(code,7);self.assertIn('::error title=Go test failure::example.org/pkg: TestOne/sub',text)
    def test_untrusted_annotation_identity_is_not_emitted(self):
        code,text,_=self.invoke(b'{"Action":"fail","Package":"pkg%0A::warning::injection","Test":"TestOne"}\n',1)
        self.assertEqual(code,1);self.assertNotIn('injection',text);self.assertIn('without a parsed test identity',text)
    def test_non_json_build_errors_keep_original_bytes(self):
        code,text,raw=self.invoke(b'compiler: missing input\n',2)
        self.assertEqual(code,2);self.assertEqual(raw,b'compiler: missing input\n');self.assertIn('without a parsed test identity',text)
    def test_argument_contract_requires_explicit_json_test(self):
        with patch.object(module.sys,'argv',['wrapper','build']),self.assertRaises(SystemExit):module.main()

if __name__=='__main__':unittest.main()
