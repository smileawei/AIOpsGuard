"""Executor-only SSH key storage. The control socket serves public material only."""

import hashlib
import os
import re
import stat
from tempfile import NamedTemporaryFile

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import remote
from ops import runtime as rt

LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,23}")
MANAGED = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,23}-[0-9a-f]{32}")
PREFIX = "og:"
LIMIT = 256


def _store():
    folder = rt.root() / "managed-ssh"
    meta = folder.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.getuid() or meta.st_mode & 0o077:
        raise ValueError("store")
    return folder


def names():
    items = remote.key_names(rt.root() / "ssh")
    try:
        items.extend(PREFIX + name for name in remote.key_names(_store()) if MANAGED.fullmatch(name))
    except (OSError, ValueError):
        pass
    return sorted(items)


def _public(private):
    key = private.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode("ascii")
    return remote.public_key(key)[0]


def public_id(public):
    return hashlib.sha256(public.encode("ascii")).hexdigest()[:32]


def _load(name):
    managed = name.startswith(PREFIX)
    leaf = name.removeprefix(PREFIX)
    if managed and not MANAGED.fullmatch(leaf):
        raise ValueError("name")
    root = _store() if managed else rt.root() / "ssh"
    path = remote.key_file(root, leaf)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        meta = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_mode & 0o077
            or meta.st_uid != os.getuid()
            or not 0 < meta.st_size <= 65536
            or meta.st_nlink != 1
        ):
            raise ValueError("key")
        raw = stream.read(65537)
    if len(raw) != meta.st_size:
        raise ValueError("key")
    try:
        private = ser.load_ssh_private_key(raw, password=None)
    except ValueError:
        if managed:
            raise
        private = ser.load_pem_private_key(raw, password=None)
    public = _public(private)
    if managed and (not isinstance(private, Ed25519PrivateKey) or not leaf.endswith("-" + public_id(public))):
        raise ValueError("identity")
    return root, leaf, public


def location(name):
    """Never fall back to a preset file when a managed identity is missing or changed."""
    if not isinstance(name, str):
        raise rt.Blocked("ssh_key")
    if not name.startswith(PREFIX):
        if not remote.KEY_NAME.fullmatch(name) or name.endswith(".pub"):
            raise rt.Blocked("ssh_key")
        return rt.root() / "ssh", name
    try:
        root, leaf, _ = _load(name)
        return root, leaf
    except (ValueError, TypeError, OSError, UnsupportedAlgorithm) as exc:
        raise rt.Blocked("ssh_key") from exc


def _create(label):
    folder = _store()
    if sum(1 for p in folder.iterdir() if MANAGED.fullmatch(p.name)) >= LIMIT:
        raise rt.Blocked("key_limit")
    private = Ed25519PrivateKey.generate()
    public = _public(private)
    filename = label + "-" + public_id(public)
    # Publish without overwriting another key. Incomplete temp files cannot be selected.
    with NamedTemporaryFile(dir=folder, prefix=".new-") as temp:
        os.fchmod(temp.fileno(), 0o600)
        temp.write(private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()))
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, folder / filename)
    fd = os.open(folder, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"name": PREFIX + filename, "public": public}


def request(data):
    if type(data) is not dict:
        raise rt.Blocked("policy")
    try:
        if set(data) == {"action", "label"} and data["action"] == "create":
            if type(data["label"]) is not str or not LABEL.fullmatch(data["label"]):
                raise rt.Blocked("policy")
            return _create(data["label"])
        if set(data) == {"action", "name"} and data["action"] == "public" and type(data["name"]) is str:
            return {"name": data["name"], "public": _load(data["name"])[2]}
    except (ValueError, TypeError, OSError, UnsupportedAlgorithm) as exc:
        raise rt.Blocked("ssh_key") from exc
    raise rt.Blocked("policy")
