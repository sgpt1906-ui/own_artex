import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from static_worker import analyze
from static_runner import bounded_output

class StaticTests(unittest.TestCase):
    def analyze_bytes(self,data):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/'sample'; path.write_bytes(data)
            return analyze(path)
    def test_harmless_pe_headers_only(self):
        data = bytearray(512)
        data[:2] = b'MZ'; struct.pack_into('<I',data,0x3c,128)
        data[128:132] = b'PE\0\0'
        struct.pack_into('<HHIIIHH',data,132,0x8664,0,0,0,0,240,0)
        struct.pack_into('<H',data,152,0x20b)
        result = self.analyze_bytes(data)
        self.assertEqual(result['content']['pe']['machine'],'x86_64')
        self.assertFalse(result['scope']['sample_execution'])
        self.assertFalse(result['scope']['full_analysis_complete'])
    def test_malformed_pe_no_execution_verdict(self):
        result = self.analyze_bytes(b'MZ'+b'X'*100)
        self.assertEqual(result['content']['pe']['status'],'malformed_or_unsupported')
    def test_apk_inventory_without_extracting(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive,'w') as output:
            output.writestr('AndroidManifest.xml',b'FIXTURE NOT A REAL APK')
            output.writestr('classes.dex',b'dex\n035\x00')
            output.writestr('lib/x86_64/fixture.so',b'FIXTURE')
            output.writestr('../escape',b'NOT EXTRACTED')
        result = self.analyze_bytes(archive.getvalue())
        self.assertTrue(result['content']['zip']['apk_manifest_present'])
        self.assertTrue(result['content']['zip']['traversal_names_present'])
        self.assertFalse(result['content']['zip']['archive_extracted'])
        self.assertEqual(result['content']['zip']['native_abis'],['x86_64'])
    def test_strings_are_bounded_untrusted_data(self):
        result = self.analyze_bytes(b'UNTRUSTED TEXT '*10000)
        self.assertLessEqual(len(result['strings'][0]['value']),200)
        self.assertTrue(result['scope']['strings_and_metadata_are_untrusted'])
    def test_zip64_locator_requires_extended_profile(self):
        data = b'PK\x06\x07'+b'\x00'*16+struct.pack('<4s4H2IH',b'PK\x05\x06',0,0,0,0,0,0,0)
        result = self.analyze_bytes(data)
        self.assertEqual(result['content']['zip']['reason'],'zip64_locator')

class OutputBoundsTests(unittest.TestCase):
    def run_child(self,script,**kwargs):
        process = subprocess.Popen([sys.executable,'-c',script],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try: return bounded_output(process,**kwargs)
        finally:
            if process.poll() is None: process.kill(); process.wait()
            process.stdout.close()
    def test_valid_output(self): self.assertEqual(self.run_child('print("ok")'),b'ok\n')
    def test_flood_rejected(self):
        with self.assertRaises(ValueError): self.run_child('print("x"*100000)',limit=1000)
    def test_timeout(self):
        with self.assertRaises(TimeoutError): self.run_child('import time; time.sleep(5)',timeout=0.05)

if __name__ == '__main__': unittest.main()

class SandboxPolicyTests(unittest.TestCase):
    def test_no_tag_race_for_attested_image(self):
        from static_runner import sandbox_args
        digest = 'sha256:'+'a'*64
        args = sandbox_args('fixture','/private/payload',digest)
        self.assertEqual(args[-1],digest)
        for option,value in (('--network','none'),('--cap-drop','ALL'),('--pids-limit','32'),('--memory','256m')):
            self.assertEqual(args[args.index(option)+1],value)
        self.assertIn('--read-only',args)
        self.assertNotIn('/var/run/docker.sock',' '.join(args))
