"""Authenticated SQLite snapshots. Never bundle service keys with the backup."""

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ops import runtime as rt


def stamp():
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(4)


def fingerprint(path):
    # Domain-separated key binds this snapshot to the original encryption keys.
    key = hmac.digest(
        rt.secret("history"), b"OpsGuard backup v1" + rt.secret("review") + rt.secret("sre"), "sha256"
    )
    digest = hmac.new(key, digestmod=hashlib.sha256)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def directory():
    folder = rt.root() / "backups"
    if folder.is_symlink():
        raise ValueError("unsafe backup folder")
    folder.mkdir(mode=0o700, exist_ok=True)
    return folder


def create():
    db = rt.root() / "db/control.sqlite3"
    if db.is_symlink() or not db.is_file():
        raise ValueError("missing database")
    temp = directory() / stamp()
    temp.mkdir(mode=0o700)
    target = temp / "control.sqlite3"
    with (
        closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as src,
        closing(sqlite3.connect(target)) as dst,
    ):
        src.backup(dst, pages=128)
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("inconsistent backup")
    (temp / "auth").write_text(fingerprint(target), encoding="ascii")
    return temp.name


def restore(name):
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}", name):
        raise ValueError("invalid snapshot name")
    snapshot = directory() / name
    source = snapshot / "control.sqlite3"
    auth = snapshot / "auth"
    if any(p.is_symlink() for p in [snapshot, source, auth]) or not hmac.compare_digest(
        fingerprint(source), auth.read_text(encoding="ascii")
    ):
        raise ValueError("snapshot signature mismatch or incorrect encryption keys")
    # Never trust or copy WAL/SHM files supplied alongside a snapshot.
    current = rt.root() / "db/control.sqlite3"
    replacement = current.with_name("restore-" + stamp() + ".sqlite3")
    with (
        closing(sqlite3.connect(source.as_uri() + "?mode=ro&immutable=1", uri=True)) as src,
        closing(sqlite3.connect(replacement)) as dst,
    ):
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("inconsistent backup")
        dst.execute("PRAGMA journal_mode=DELETE")
        dst.execute(
            "UPDATE panel_run SET status='cancelled',code='interrupted',finished=CURRENT_TIMESTAMP WHERE status IN ('running','queued')"
        )
        dst.execute("DELETE FROM django_session")
        dst.commit()
    # No approvals, queued work or login sessions survive a restore.
    rt.publish("policy/access.json", {})
    rt.publish("activity/live.json", {})
    saved = directory() / ("before-" + stamp())
    saved.mkdir(mode=0o700)
    moved = []
    try:
        for suffix in ("", "-wal", "-shm", "-journal"):
            original = current.with_name(current.name + suffix)
            if original.exists():
                os.replace(original, saved / original.name)
                moved.append(original)
        os.replace(replacement, current)
    except OSError:
        for original in moved:
            os.replace(saved / original.name, original)
        raise
    return saved.name


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["create"]:
        print(create())
    elif len(sys.argv) == 3 and sys.argv[1] == "restore":
        print("Previous database preserved in", restore(sys.argv[2]))
    else:
        raise SystemExit("usage: backup.py create | restore <name>")
