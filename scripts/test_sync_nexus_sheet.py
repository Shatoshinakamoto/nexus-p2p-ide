#!/usr/bin/env python3
"""scripts/test_sync_nexus_sheet.py -- unit tests for scripts/sync_nexus_sheet.py (TEST TOOLING).

Covers: an engine checkout without some of the files changes nothing unless --remove is given; --check never writes; a
link is refused (CWE-59). Works in throw-away folders only.
Run: python3 -I -m unittest discover -s scripts -p test_sync_nexus_sheet.py
Dependencies: Python standard library only.
"""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sync_nexus_sheet as sync  # noqa: E402


class SyncTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.engine, self.copy = Path(tmp.name) / "engine", Path(tmp.name) / "copy"
        self.crate = self.engine / "crates" / "nexus-sheet"
        for folder, names in ((self.crate, {"lib.rs": "new"}), (self.copy, {"lib.rs": "old", "edit.rs": "x"})):
            (folder / "src").mkdir(parents=True)
            for name, text in names.items():
                (folder / "src" / name).write_text(text)
        old = sync.HERE, sync.LIST
        self.addCleanup(lambda: (setattr(sync, "HERE", old[0]), setattr(sync, "LIST", old[1])))
        sync.HERE, sync.LIST = self.copy, self.copy / "SOURCE.sha256"

    def run_it(self, *options):
        """Exit code and error text of one call."""
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            return sync.main(["--engine", str(self.engine), *options]), err.getvalue()

    def state(self):
        return {p.name: p.read_text() for p in (self.copy / "src").iterdir()}

    def test_an_older_engine_changes_nothing(self):
        code, err = self.run_it()
        self.assertEqual((code, self.state()), (2, {"lib.rs": "old", "edit.rs": "x"}))
        self.assertIn("src/edit.rs", err)
        self.assertFalse(sync.LIST.exists())

    def test_remove_takes_the_dropped_file_out(self):
        self.assertEqual(self.run_it("--remove")[0], 0)
        self.assertEqual(self.state(), {"lib.rs": "new"})
        self.assertEqual(self.run_it("--check")[0], 0)

    def test_check_only_compares(self):
        self.assertEqual(self.run_it("--check", "--remove")[0], 1)
        self.assertEqual(self.state(), {"lib.rs": "old", "edit.rs": "x"})

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs links")
    def test_a_link_is_refused(self):
        (self.crate / "src" / "edit.rs").symlink_to("/etc/hostname")
        self.assertEqual(self.run_it()[0], 2)
        self.assertEqual(self.state()["lib.rs"], "old")


if __name__ == "__main__":
    unittest.main()
