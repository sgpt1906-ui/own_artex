import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from quarantine import QuarantineError, Store

class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workspace = self.root/'workspace'; self.workspace.mkdir()
        (self.workspace/'fixture.exe').write_bytes(b'HARMLESS FIXTURE ONLY\x00'*40)
        self.store = Store(self.root/'store')
    def tearDown(self): self.temp.cleanup()
    def test_import_identity_integrity_and_modes(self):
        result = self.store.import_file(self.workspace,'fixture.exe')
        metadata,payload = self.store.item(result['sample_id'])
        self.assertEqual(metadata,result)
        self.assertEqual(hashlib.sha256(payload.read_bytes()).hexdigest(),result['sha256'])
        self.assertEqual(payload.stat().st_mode & 0o777,0o400)
        self.assertEqual(payload.parent.stat().st_mode & 0o777,0o700)
        self.assertNotIn('fixture',result['sample_id'])
    def test_traversal_and_absolute_rejected(self):
        for name in ('../fixture.exe','/tmp/anything','./fixture.exe','a//b','a/../b','a\\b'):
            with self.subTest(name=name), self.assertRaises(QuarantineError): self.store.import_file(self.workspace,name)
    def test_symlink_file_directory_and_hardlink_rejected(self):
        (self.workspace/'link').symlink_to(self.workspace/'fixture.exe')
        with self.assertRaises(OSError): self.store.import_file(self.workspace,'link')
        (self.workspace/'dir').symlink_to(self.workspace,target_is_directory=True)
        with self.assertRaises(OSError): self.store.import_file(self.workspace,'dir/fixture.exe')
        os.link(self.workspace/'fixture.exe',self.workspace/'hardlink')
        with self.assertRaises(QuarantineError): self.store.import_file(self.workspace,'hardlink')
    def test_fifo_does_not_block(self):
        os.mkfifo(self.workspace/'fifo')
        with self.assertRaises(QuarantineError): self.store.import_file(self.workspace,'fifo')
    def test_size_and_object_backpressure(self):
        small = Store(self.root/'small',max_file_bytes=1,max_store_bytes=2)
        with self.assertRaises(QuarantineError): small.import_file(self.workspace,'fixture.exe')
        limited = Store(self.root/'limited',max_samples=1)
        limited.import_file(self.workspace,'fixture.exe')
        with self.assertRaises(QuarantineError): limited.import_file(self.workspace,'fixture.exe')
    def test_private_root_required(self):
        public = self.root/'public'; public.mkdir(mode=0o755)
        with self.assertRaises(QuarantineError): Store(public)
    def test_report_versions_retained(self):
        item = self.store.import_file(self.workspace,'fixture.exe')
        one = self.store.save_report(item['sample_id'],{'evidence':'one'})
        two = self.store.save_report(item['sample_id'],{'evidence':'two'})
        self.assertNotEqual(one['report_id'],two['report_id'])
        self.assertEqual(len(list((self.store.root/item['sample_id']).glob('analysis-*.json'))),2)
    def test_opaque_selection_and_tamper_rejected(self):
        with self.assertRaises(QuarantineError): self.store.item('../../private')
        item = self.store.import_file(self.workspace,'fixture.exe')
        _,path = self.store.item(item['sample_id'])
        path.chmod(0o600); path.write_bytes(b'changed')
        with self.assertRaises(QuarantineError): self.store.item(item['sample_id'])

if __name__ == '__main__': unittest.main()

class QuarantinePressureTests(unittest.TestCase):
    def test_orphan_staging_directory_counts_towards_capacity(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            workspace = root/'workspace'; workspace.mkdir()
            (workspace/'fixture').write_bytes(b'harmless')
            store = Store(root/'store',max_samples=1)
            (store.root/'.part-crashed-before-payload').mkdir(mode=0o700)
            with self.assertRaises(QuarantineError): store.import_file(workspace,'fixture')
    def test_concurrent_imports_enforce_single_capacity(self):
        from concurrent.futures import ThreadPoolExecutor
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            workspace = root/'workspace'; workspace.mkdir()
            (workspace/'fixture').write_bytes(b'harmless')
            store = Store(root/'store',max_samples=1)
            def attempt(_):
                try: return store.import_file(workspace,'fixture')['sample_id']
                except QuarantineError: return None
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(attempt,range(16)))
            self.assertEqual(sum(result is not None for result in results),1)
    def test_report_pressure_preserves_original_sample(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            workspace = root/'workspace'; workspace.mkdir()
            (workspace/'fixture').write_bytes(b'harmless')
            store = Store(root/'store',max_file_bytes=4096,max_store_bytes=8192)
            item = store.import_file(workspace,'fixture')
            with self.assertRaises(QuarantineError): store.save_report(item['sample_id'],{'data':'x'*8192})
            self.assertEqual(store.item(item['sample_id'])[1].read_bytes(),b'harmless')
