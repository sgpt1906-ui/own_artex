"""Numeric-UID one-shot operations; no sudo user database or ambient secrets."""
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import run_host_operation as operation

class HostOperationContracts(unittest.TestCase):
    def test_fixed_operations_drop_numeric_ids_and_do_not_inherit_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime=Path(temporary)/'runtime';runtime.mkdir(mode=0o711)
            state=Path(temporary)/'state';state.mkdir(mode=0o700)
            code=runtime/'host-code';code.mkdir()
            for name in operation.OPERATIONS.values():(code/name).write_text('# fixed synthetic unit source\n')
            uploader=runtime/'uploader';uploader.mkdir(mode=0o700)
            for name in ('rclone.conf','recipient'):(uploader/name).write_text('GENERATED-PRIVATE-CONFIG');(uploader/name).chmod(0o600)
            actual=Path.stat
            def trusted_stat(path,*args,**kwargs):
                info=actual(path,*args,**kwargs)
                uid=10002 if path==state or path==uploader or path.parent==uploader else 0
                return SimpleNamespace(st_uid=uid,st_mode=info.st_mode,st_nlink=info.st_nlink)
            with patch.object(operation.os,'geteuid',return_value=0),patch.object(Path,'stat',trusted_stat),patch.object(operation.subprocess,'run',return_value=SimpleNamespace(returncode=0)) as run,patch.dict(os.environ,{'GITHUB_TOKEN':'GENERATED-NOT-FOR-CHILD','ARTEX_DRIVE_RCLONE_CONFIG':'GENERATED-NOT-FOR-CHILD'}):
                self.assertEqual(operation.run(runtime,state,'checkpoint','gdrive:owned'),0)
                kwargs=run.call_args.kwargs;args=run.call_args.args[0]
                self.assertEqual(args[:2],['/usr/bin/python3',str(code/'analysis_persistence.py')])
                self.assertEqual(kwargs['user'],10002);self.assertEqual(kwargs['group'],10002);self.assertEqual(kwargs['extra_groups'],[])
                self.assertEqual(kwargs['env']['PATH'],'/usr/local/bin:/usr/bin:/bin')
                self.assertEqual(kwargs['env']['RCLONE_CONFIG'],str(uploader/'rclone.conf'))
                self.assertNotIn('GENERATED-NOT-FOR-CHILD',str(kwargs));self.assertNotIn('GENERATED-PRIVATE-CONFIG',str(args)+str(kwargs))
                self.assertEqual(operation.run(runtime,state,'quiesce'),0)
                self.assertNotIn('RCLONE_CONFIG',run.call_args.kwargs['env'])
                with self.assertRaises(ValueError):operation.run(runtime,state,'shell')
                with self.assertRaises(ValueError):operation.run(runtime,state,'checkpoint','--arbitrary')
                with self.assertRaises(ValueError):operation.run(runtime,state,'quiesce','gdrive:owned')

if __name__=='__main__':unittest.main()
