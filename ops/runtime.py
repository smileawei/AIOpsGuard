"""Small shared runtime. Secrets are files, never inferred from user sessions."""

import json
import os
import signal
import tempfile
import time
from base64 import b64decode, b64encode
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from guard import unique_json

BASE = Path(__file__).resolve().parents[1]
DIRECTORIES = (
    "db",
    "secrets",
    "policy",
    "inventory",
    "reviewcfg",
    "activity",
    "reviewbus",
    "execbus",
    "keybus",
    "managed-ssh",
    "reviewdb",
    "execdb",
    "ssh",
)
SECRETS = ("django", "sre", "review", "history", "sign", "verify")


class Blocked(Exception):
    """The only errors exposed externally are fixed, non-sensitive codes."""

    def __init__(self, code="denied"):
        self.code = code
        super().__init__(code)


def root():
    return Path(os.environ.get("OPSGUARD_HOME", BASE / "runtime"))


def initialize(path):
    """Create a fresh environment or validate the complete existing set."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name in DIRECTORIES:
        folder = path / name
        if folder.is_symlink():
            raise ValueError("unsafe directory")
        folder.mkdir(mode=0o700, exist_ok=True)
    files = [path / "secrets" / n for n in SECRETS]
    if any(f.exists() for f in files):
        if any(
            f.is_symlink() or not f.is_file() or f.stat().st_mode & 0o077 or f.stat().st_size != 32
            for f in files
        ):
            raise ValueError("incomplete or unsafe secrets")
        private = Ed25519PrivateKey.from_private_bytes((path / "secrets/sign").read_bytes())
        if private.public_key().public_bytes_raw() != (path / "secrets/verify").read_bytes():
            raise ValueError("mismatched signing keys")
        return
    if (path / "db/control.sqlite3").exists():
        raise ValueError("restore the original secrets before starting")
    signer = Ed25519PrivateKey.generate()
    pair = {"sign": signer.private_bytes_raw(), "verify": signer.public_key().public_bytes_raw()}
    for f in files:
        with os.fdopen(os.open(f, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(pair.get(f.name, os.urandom(32)))


def secret(name):
    if name not in SECRETS:
        raise Blocked("credential")
    path = Path(os.environ.get("OPSGUARD_SECRETS", root() / "secrets")) / name
    raw = path.read_bytes()
    if len(raw) != 32:
        raise Blocked("credential")
    return raw


def seal(role, raw, aad):
    nonce = os.urandom(12)
    data = AESGCM(secret(role)).encrypt(nonce, raw.encode(), aad.encode())
    return b64encode(nonce + data).decode("ascii")


def open_seal(role, token, aad):
    try:
        data = b64decode(token, validate=True)
        return AESGCM(secret(role)).decrypt(data[:12], data[12:], aad.encode()).decode()
    except (InvalidTag, ValueError, OSError, TypeError) as exc:
        raise Blocked("credential") from exc


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def publish(name, data):
    target = root() / name
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as fp:
        fp.write(canonical(data))
        fp.flush()
        os.fsync(fp.fileno())
    os.replace(fp.name, target)


def read(name):
    try:
        return unique_json((root() / name).read_bytes())
    except (OSError, ValueError) as exc:
        raise Blocked("unavailable") from exc


def heartbeat(name, **extra):
    publish(name, dict(at=int(time.time()), **extra))


def fresh(name, age=45):
    try:
        status = read(name)
        if time.time() - age < status["at"] <= time.time() + 1:
            return status
    except (Blocked, KeyError, TypeError):
        pass
    return {}


@contextmanager
def limit(seconds):
    """Hard wall-clock limit in a single-threaded worker, including DNS."""
    if seconds <= 0:
        raise TimeoutError()

    def expired(*_):
        raise TimeoutError()

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
