import os
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from ops import runtime as rt
from scripts import backup


class Backup(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = mock.patch.dict(os.environ, OPSGUARD_HOME=tmp.name, OPSGUARD_SECRETS=tmp.name + "/secrets")
        env.start()
        self.addCleanup(env.stop)
        rt.initialize(self.root)
        self.db = self.root / "db/control.sqlite3"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE panel_run(status TEXT, code TEXT,finished TEXT);
        CREATE TABLE django_session(id TEXT);
        INSERT INTO panel_run VALUES ('queued','',NULL),('running','',NULL),('done','',NULL);
        INSERT INTO django_session VALUES ('old');
        """)

    def test_standalone_copy_and_rollback(self):
        name = backup.create()
        self.conn.execute("DELETE FROM panel_run")
        self.conn.commit()
        self.conn.close()
        backup.restore(name)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(
                db.execute("SELECT status FROM panel_run").fetchall(),
                [("cancelled",), ("cancelled",), ("done",)],
            )
            self.assertEqual(db.execute("SELECT * FROM django_session").fetchall(), [])
        self.assertEqual(rt.read("policy/access.json"), {})
        self.assertTrue(list((self.root / "backups").glob("before-*")))

    def test_tampered_and_wrong_secrets(self):
        name = backup.create()
        self.conn.close()
        with self.assertRaises(ValueError):
            backup.restore("../not-a-backup")
        snap = self.root / "backups" / name / "control.sqlite3"
        previous = snap.read_bytes()
        snap.write_bytes(previous + b"wrong")
        self.assertRaises(ValueError, backup.restore, name)
        snap.write_bytes(previous)
        (self.root / "secrets/history").write_bytes(os.urandom(32))
        self.assertRaises(ValueError, backup.restore, name)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM panel_run").fetchone(), (3,))
