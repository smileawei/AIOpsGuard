"""Check the installer with an unprivileged, offline, stdio-only OpenSSH fixture."""

import os
import shlex
import subprocess
from pathlib import Path

import remote
from ops import sshkeys
from panel import enrollment

home = Path("/tmp/fixture")
assert os.getuid() > 0 and os.environ["HOME"] == str(home)
assert {p.name for p in Path("/sys/class/net").iterdir()} == {"lo"}
os.umask(0o077)
home.mkdir()
os.environ["OPSGUARD_HOME"] = str(home)
(home / "managed-ssh").mkdir()
(home / ".ssh").mkdir()
for name in ("identity", "host"):
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(home / name)], check=True)
auth = home / ".ssh" / "authorized_keys"
auth.write_text((home / "identity.pub").read_text())
pinned = remote.public_key((home / "host.pub").read_text().strip())[0]
(home / "known_hosts").write_text("opsguard-pinned " + pinned + "\n")
(home / "sshd_config").write_text(f"""HostKey {home}/host
LogLevel ERROR
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
AllowUsers opsguard
AuthorizedKeysFile {auth}
""")
pipe = "-oProxyCommand=/usr/sbin/sshd -i -e -f " + str(home / "sshd_config")
identity = sshkeys.request({"action": "create", "label": "fixture"})
directory, filename = sshkeys.location(identity["name"])
user = "opsguard"
ip = "192.0.2.91"
extra = [pipe, "-oHostKeyAlias=opsguard-pinned", "-oUserKnownHostsFile=" + str(home / "known_hosts")]
client = [
    "ssh",
    "-F",
    "/dev/null",
    "-oIdentitiesOnly=yes",
    "-oIdentityAgent=none",
    "-oBatchMode=yes",
    "-i",
    str(home / "identity"),
    *extra,
]
line = enrollment.commands(ip, 2222, user, identity["public"])["ssh"]
line = line.replace(" | ssh ", " | " + shlex.join(client) + " ", 1)
line = line.replace("/etc/ssh/ssh_host_ed25519_key.pub", str(home / "host.pub"))
for _ in range(2):
    receipt = subprocess.check_output(["/bin/sh", "-ec", line], timeout=12, text=True)
    assert receipt.strip() == pinned + " " + remote.public_key(pinned)[1]
    assert auth.read_text().count(identity["public"]) == 1
print("Idempotent SSH installation and host identity verified")
target = {"address": ip, "username": user, "port": 2222, "key_name": filename, "host_key": pinned}
remote.SSH.append(pipe)
try:
    remote.probe(
        target | {"host_key": identity["public"]}, "health", directory, 9, before_connect=lambda: None
    )
except remote.ProbeError as exc:
    assert str(exc) == "host_key"
else:
    raise AssertionError("Mismatched host key accepted")
for name in remote.PROBES:
    try:
        remote.probe(target, name, directory, 9, before_connect=lambda: None)
    except remote.ProbeError as exc:
        assert str(exc) == "unsupported" and name in ("services", "io", "oom"), (name, str(exc))
    print(name, "ok")
reject = subprocess.run(
    [*remote.SSH, *extra[1:], "-i", str(directory / filename), "-l", user, "--", ip, "true"],
    capture_output=True,
    timeout=8,
)
assert reject.returncode == 126 and not reject.stdout, (reject.returncode, reject.stderr)
print("OpenSSH restricted command enforcement verified")
