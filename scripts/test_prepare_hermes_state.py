#!/usr/bin/env python3
import os
import stat
import tempfile
import unittest
from pathlib import Path

from prepare_hermes_state import prepare_state


class PrepareHermesStateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hermes-state-test-")
        self.addCleanup(self.tmp.cleanup)
        self.parent = Path(self.tmp.name)
        self.root = self.parent / "hermes"

    def test_creates_private_tree_and_canonicalizes_modes(self):
        nested = self.root / "skills" / "custom"
        nested.mkdir(parents=True, mode=0o755)
        state_file = nested / "SKILL.md"
        state_file.write_text("private state\n", encoding="utf-8")
        for path in (self.root, self.root / "skills", nested):
            path.chmod(0o755)
        state_file.chmod(0o644)

        prepare_state(self.root, os.geteuid(), os.getegid())

        for path in (self.root, self.root / "skills", nested):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            self.assertEqual(path.stat().st_uid, os.geteuid())
            self.assertEqual(path.stat().st_gid, os.getegid())
        self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)
        self.assertEqual(state_file.stat().st_uid, os.geteuid())
        self.assertEqual(state_file.stat().st_gid, os.getegid())

    def test_creates_missing_state_root(self):
        prepare_state(self.root, os.geteuid(), os.getegid())
        self.assertTrue(self.root.is_dir())
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)

    @unittest.skipUnless(os.geteuid() == 0, "requires root to verify the production ownership policy")
    def test_default_policy_sets_root_ownership_and_private_modes(self):
        nested = self.root / "skills" / "custom"
        nested.mkdir(parents=True, mode=0o755)
        state_file = nested / "SKILL.md"
        state_file.write_text("private state\\n", encoding="utf-8")

        prepare_state(self.root)

        for path in (self.root, self.root / "skills", nested):
            info = path.stat()
            self.assertEqual((info.st_uid, info.st_gid), (0, 0))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o700)
        info = state_file.stat()
        self.assertEqual((info.st_uid, info.st_gid), (0, 0))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)

    def test_refuses_symlink_hardlink_and_special_files(self):
        self.root.mkdir(mode=0o700)
        outside = self.parent / "outside"
        outside.write_text("outside", encoding="utf-8")
        (self.root / "linked").symlink_to(outside)
        with self.assertRaises(ValueError):
            prepare_state(self.root, os.geteuid(), os.getegid())
        (self.root / "linked").unlink()

        os.link(outside, self.root / "hardlinked")
        with self.assertRaises(ValueError):
            prepare_state(self.root, os.geteuid(), os.getegid())
        (self.root / "hardlinked").unlink()

        os.mkfifo(self.root / "pipe")
        with self.assertRaises(ValueError):
            prepare_state(self.root, os.geteuid(), os.getegid())

    def test_refuses_symlink_state_root(self):
        self.root.mkdir(mode=0o700)
        alias = self.parent / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            prepare_state(alias, os.geteuid(), os.getegid())

    def test_refuses_parent_traversal(self):
        with self.assertRaises(ValueError):
            prepare_state(self.parent / ".." / "outside", os.geteuid(), os.getegid())


if __name__ == "__main__":
    unittest.main()
