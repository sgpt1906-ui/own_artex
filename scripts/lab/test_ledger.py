import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid

from broker import Broker
from ledger import backup, copy_database, restore


class FakeGitHub:
    def __init__(self): self.calls = 0
    def dispatch(self, profile, sid): self.calls += 1


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root/'state'
        self.state.mkdir(mode=0o700)
        self.github = FakeGitHub()
        self.service = Broker(self.state/'broker.db', self.github)
        self.sid = str(uuid.uuid4())
        self.request = {'session_id':self.sid, 'profile':'android-preflight'}
    def tearDown(self):
        self.service.db.close()
        self.temp.cleanup()
    def test_online_wal_backup_and_private_restore(self):
        self.service.db.execute('PRAGMA journal_mode=WAL')
        self.service.submit(self.request)
        (self.state/'pat').write_text('NOT_PART_OF_LEDGER')
        output = self.root/'checkpoint.db'
        self.assertTrue(backup(self.state,output))
        self.assertNotIn(b'NOT_PART_OF_LEDGER',output.read_bytes())
        restored = self.root/'restored'
        restore(output,restored,os.getuid(),os.getgid())
        self.assertEqual(restored.stat().st_mode & 0o777,0o700)
        self.assertEqual((restored/'broker.db').stat().st_mode & 0o777,0o600)
        target = Broker(restored/'broker.db',self.github)
        try:
            self.assertEqual(target.submit(self.request)['state'],'dispatched')
            self.assertEqual(self.github.calls,1)
        finally: target.db.close()
    def test_inflight_checkpoint_restores_uncertain_not_redispatched(self):
        self.service.db.execute('INSERT INTO sessions(id,profile,state,created) VALUES (?,?,?,?)',
                                (self.sid,'android-preflight','dispatching',0))
        self.service.db.commit()
        checkpoint = self.root/'checkpoint'
        backup(self.state,checkpoint)
        target = Broker(checkpoint,self.github)
        try:
            self.assertEqual(target.submit(self.request)['state'],'uncertain')
            self.assertEqual(self.github.calls,0)
        finally: target.db.close()
    def test_missing_optional_ledger(self):
        self.assertFalse(backup(self.root/'missing', self.root/'not-created'))
        self.assertFalse((self.root/'not-created').exists())
    def test_no_overwrite(self):
        output = self.root/'existing'
        output.write_text('keep')
        with self.assertRaises(FileExistsError): backup(self.state,output)
        self.assertEqual(output.read_text(),'keep')
    def test_symlink_and_nonprivate_state_rejected(self):
        link = self.root/'linked-state'; link.symlink_to(self.state,target_is_directory=True)
        with self.assertRaises(ValueError): backup(link,self.root/'checkpoint')
        self.state.chmod(0o755)
        with self.assertRaises(ValueError): backup(self.state,self.root/'checkpoint')
    def test_unexpected_tables_and_triggers_rejected(self):
        self.service.db.execute('CREATE TABLE secrets (value TEXT)')
        self.service.db.commit()
        with self.assertRaises(ValueError): backup(self.state,self.root/'checkpoint')
        self.assertFalse((self.root/'checkpoint').exists())
    def test_corrupt_source_rejected_without_partial_output(self):
        source = self.root/'corrupt'
        source.write_bytes(b'not a database')
        with self.assertRaises(sqlite3.DatabaseError): copy_database(source,self.root/'checkpoint')
        self.assertFalse((self.root/'checkpoint').exists())
    def test_restore_requires_fresh_directory(self):
        checkpoint = self.root/'checkpoint'
        backup(self.state,checkpoint)
        with self.assertRaises(ValueError): restore(checkpoint,self.state)


if __name__ == '__main__': unittest.main()
