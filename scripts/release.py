"""Audit the Git index and reachable history; optionally zip only reviewed index blobs."""

import argparse
import re
import subprocess
from hashlib import sha256
from pathlib import Path, PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


def git(*args):
    return subprocess.check_output(["git", *args])


FORBIDDEN = {
    ".git",
    ".work",
    ".legacy-local",
    ".venv",
    "deploy",
    "runtime",
    "data",
    "secrets",
    "backups",
    "__pycache__",
    "node_modules",
    ".aws",
    ".ssh",
    "dist",
}
CHECKS = {
    "private key": rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "credential": rb"(?:\bsk-[A-Za-z0-9_-]{25,}|\bgh[pousr]_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{30,}|\bAKIA[A-Z0-9]{16})",
    "credential URL": rb"://[^/\s]+:[^/\s]+@|[?&](?:token|key|secret)=[a-zA-Z0-9_-]{16,}",
    "personal path": rb"/(?:home|Users)/[\w.-]+/|/root/\.ssh",
    "personal email": rb"[\w.+-]+@(?:gmail|outlook|yahoo|qq|icloud|hotmail)\.com\b",
    "deployment fingerprint": rb"SHA256:[a-zA-Z0-9+/]{43}(?![a-zA-Z0-9+/])",
}


def problem(name, data):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or any(s in FORBIDDEN for s in path.parts):
        return "local path"
    if re.fullmatch(r"(?:docker-)?compose\.override\.ya?ml", path.name, re.I):
        return "local file"
    if (path.name.startswith(".env") and path.name != ".env.example") or re.search(
        r"\.(key|pem|p12|pfx|pub|sqlite3?|db|log|sock|pyc|tar|zip)(?:$|[-.])", path.name, re.I
    ):
        return "local file"
    if name.startswith("docs/screens/") and path.suffix == ".png" and data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    if b"\0" in data or len(data) > 2_000_000:
        return "unreviewed binary or large file"
    for reason, pattern in CHECKS.items():
        if re.search(pattern, data, re.I):
            return reason
    if not name.startswith("test") and re.search(
        rb"(?<![0-9.])(?:10\.\d+|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+\b(?!/)", data
    ):
        return "private address"
    return None


def verify():
    entries = {}
    seen = set()
    issues = []

    def check(name, oid):
        data = git("cat-file", "blob", oid)
        reason = problem(name, data)
        if reason:
            issues.append((name, reason))
        seen.add((name, oid))
        return data

    for row in git("ls-files", "--stage", "-z").split(b"\0"):
        if not row:
            continue
        attr, path = row.split(b"\t", 1)
        mode, oid, stage = attr.decode().split()
        name = path.decode()
        if stage != "0" or mode not in ("100644", "100755"):
            raise SystemExit("Unresolved, symlink or non-file entry: " + name)
        entries[name] = (int(mode, 8), check(name, oid))
    if not entries:
        raise SystemExit("The index is empty. Review and stage public files first.")
    for row in git("rev-list", "--objects", "--all").decode().splitlines():
        oid, _, name = row.partition(" ")
        if not name or (name, oid) in seen:
            continue
        if git("cat-file", "-t", oid).strip() == b"blob":
            check(name, oid)
    if issues:
        for path, reason in issues:
            print(f"Review {path} ({reason})")
        raise SystemExit("Release checks failed")
    print(f"Checked {len(entries)} index files, {len(seen)} unique paths and revisions.")
    return entries


def archive(entries):
    version = entries["VERSION"][1].decode().strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("version")
    folder = Path("dist")
    folder.mkdir(exist_ok=True)
    name = f"AIOpsGuard-v{version}"
    target = folder / (name + "-src.zip")
    with ZipFile(target, "w", compression=ZIP_DEFLATED) as out:
        for path, (mode, data) in sorted(entries.items()):
            info = ZipInfo(name + "/" + path)
            info.external_attr = mode << 16
            out.writestr(info, data, compress_type=ZIP_DEFLATED)
    digest = sha256(target.read_bytes()).hexdigest()
    target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    print(target, digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", action="store_true")
    args = parser.parse_args()
    files = verify()
    if args.archive:
        archive(files)
