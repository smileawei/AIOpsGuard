"""Fixed Linux probes and strict OpenSSH execution. No model-supplied shell text."""

import base64
import hashlib
import ipaddress
import os
import re
import selectors
import shlex
import signal
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from guard import LOCAL, alias, validate
from service import FIELDS, checked

# No user data is ever interpolated into these literal commands.
PROBES = {
    "health": """LC_ALL=C awk 'FILENAME=="/proc/loadavg"{l=$1} FILENAME=="/proc/uptime"{u=int($1)} /^cpu[0-9]+ /{n++} END{print l,u,n}' /proc/loadavg /proc/uptime /proc/stat""",
    "memory": """LC_ALL=C awk '/^MemTotal:/{t=$2}/^MemAvailable:/{a=$2}/^SwapFree:/{s=$2}/^SwapTotal:/{b=$2}END{print t,a,s,b}' /proc/meminfo""",
    "disk": """export LC_ALL=C; df -Pk / | awk 'NR==2{print $2,$4}'; df -Pi / | awk 'NR==2{print $2,$4}'""",
    "cpu": """export LC_ALL=C; for sample in 1 2; do awk '/^cpu /{print $2,$3,$4,$5,$6,$7,$8,$9;exit}' /proc/stat; if [ "$sample" = 1 ]; then sleep 1; fi; done""",
    "io": """test -r /proc/pressure/io || exit 3; LC_ALL=C awk '/^pgpgin /{i=$2}/^pgpgout /{o=$2}/^some /{split($2,p,"=");a=p[2]}END{print i,o,a}' /proc/vmstat /proc/pressure/io""",
    "oom": """export LC_ALL=C; grep -q '^oom_kill ' /proc/vmstat || exit 3; awk '/^oom_kill /{print $2}' /proc/vmstat; sleep 1; awk '/^oom_kill /{print $2}' /proc/vmstat""",
    "services": """export LC_ALL=C; test -d /run/systemd/system || exit 3; systemctl is-system-running 2>/dev/null; failed=$(systemctl list-units --type=service --state=failed --no-legend --plain --no-pager) || exit 3; printf '%s\\n' "$failed" | awk 'NF{n++}END{print n+0}'; for unit in nginx.service docker.service sshd.service; do if [ "$(systemctl show --property=LoadState --value "$unit" 2>/dev/null)" = loaded ]; then systemctl is-active "$unit" 2>/dev/null || :; else echo unavailable; fi; done""",
}

SSH = [
    "/usr/bin/ssh",
    "-F",
    "/dev/null",
    "-nT",
    "-oBatchMode=yes",
    "-oIdentitiesOnly=yes",
    "-oIdentityAgent=none",
    "-oForwardAgent=no",
    "-oClearAllForwardings=yes",
    "-oStrictHostKeyChecking=yes",
    "-oUpdateHostKeys=no",
    "-oGlobalKnownHostsFile=/dev/null",
    "-oPreferredAuthentications=publickey",
    "-oConnectTimeout=4",
    "-oControlMaster=no",
    "-oPermitLocalCommand=no",
    "-oVerifyHostKeyDNS=no",
    "-oPasswordAuthentication=no",
    "-oNumberOfPasswordPrompts=0",
    "-oCheckHostIP=no",
]
KEY_NAME = re.compile(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,63}")
USER = re.compile(r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}")


def destination(host):
    if not isinstance(host, str) or not 1 <= len(host) <= 253 or "%" in host:
        raise ValueError("host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if (
            host.lower().split(".")[-1] == "localhost"
            or host.lower() in {"metadata", "metadata.google.internal", "instance-data.ec2.internal"}
            or re.fullmatch("[0-9.]+", host)
            or not all(
                re.fullmatch("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", word)
                for word in host.split(".")
            )
        ):
            raise ValueError("host") from None
        return host.lower()
    ip = getattr(address, "ipv4_mapped", None) or address
    if str(ip) in {"fd00:ec2::254", "168.63.129.16", "100.100.100.200"}:
        raise ValueError("reserved destination")
    if ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified or ip.is_reserved:
        raise ValueError("host")
    return str(ip)


def public_key(value):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_public_key

    parts = value.strip().split()
    if len(parts) < 2 or len(value) > 4096 or "\n" in value or "\r" in value:
        raise ValueError("key")
    if parts[0] not in (
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
    ):
        raise ValueError("key")
    pair = " ".join(parts[:2])
    key = load_ssh_public_key(pair.encode())
    if (parts[0] == "ssh-rsa" and key.key_size < 2048) or key.public_bytes(
        Encoding.OpenSSH, PublicFormat.OpenSSH
    ) != pair.encode():
        raise ValueError("key")
    digest = hashlib.sha256(base64.b64decode(parts[1], validate=True)).digest()
    return pair, "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def key_file(root, name):
    if not KEY_NAME.fullmatch(name) or name.endswith((".pub", "-cert.pub")):
        raise ValueError("key")
    path = root / name
    st = path.lstat()
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.getuid()
        or st.st_mode & 0o077
        or not 0 < st.st_size <= 65536
    ):
        raise ValueError("key mode")
    return path


def key_names(root):
    result = []
    for path in root.iterdir():
        try:
            key_file(root, path.name)
        except (OSError, ValueError):
            continue
        result.append(path.name)
    return sorted(result)


def decode(action, raw):
    if len(raw) > 256 or action not in PROBES:
        raise ValueError("size")
    fields = raw.split()
    if len(fields) != {"cpu": 16, "oom": 2}.get(action, len(FIELDS[action])):
        raise ValueError("length")
    values = []
    for i, field in enumerate(fields):
        if action == "services" and i != 1:
            values.append(field.decode("ascii"))
            continue
        decimal = (action == "health" and i == 0) or (action == "io" and i == 2)
        if not re.fullmatch(rb"[0-9]{1,18}(?:\.[0-9]{1,6})?" if decimal else rb"[0-9]{1,18}", field):
            raise ValueError("metric")
        values.append(float(field) if decimal else int(field))
    if action == "cpu":
        diff = [b - a for a, b in zip(values[:8], values[8:], strict=True)]
        total = sum(diff)
        if min(diff) < 0 or total <= 0:
            raise ValueError("cpu")
        values = [round(100 * x / total, 2) for x in (total - diff[3] - diff[4], diff[2], diff[4])]
    elif action == "oom":
        values = [values[1], values[1] - values[0]]
    elif action in ("disk", "io"):
        values[0] *= 1024
        values[1] *= 1024
    result = dict(zip(FIELDS[action], values, strict=True))
    checked(action, result)
    return result


class ProbeError(Exception):
    """Only safe error codes may cross the process boundary."""


def capture(command, timeout):
    if timeout <= 0:
        raise TimeoutError()
    deadline = time.monotonic() + timeout
    env = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LC_ALL": "C"}
    with (
        subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=env,
        ) as proc,
        selectors.DefaultSelector() as poll,
    ):
        try:
            out, err = bytearray(), bytearray()
            poll.register(proc.stdout, selectors.EVENT_READ, (out, 256))
            poll.register(proc.stderr, selectors.EVENT_READ, (err, 2048))
            while poll.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not (events := poll.select(remaining)):
                    raise TimeoutError()
                for key, _ in events:
                    buf, limit = key.data
                    chunk = os.read(key.fd, limit + 1 - len(buf))
                    if not chunk:
                        poll.unregister(key.fileobj)
                    buf.extend(chunk)
                    if len(buf) > limit:
                        raise ValueError("output")
            status = proc.wait(timeout=max(0, deadline - time.monotonic()))
            if status == 255:
                if b"Host key verification failed" in err or b"HOST IDENTIFICATION" in err:
                    raise ProbeError("host_key")
                if b"Permission denied" in err:
                    raise ProbeError("ssh_auth")
                raise ProbeError("ssh_unreachable")
            if status == 3:
                raise ProbeError("unsupported")
            if status != 0:
                raise ValueError("probe")
            return bytes(out)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError() from exc
        finally:
            if proc.poll() is None or poll.get_map():
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()


def probe(row, action, root, timeout, *, before_connect):
    """Only accepts the admin-published host record, never caller-provided options."""
    if (
        action not in PROBES
        or not USER.fullmatch(row["username"])
        or type(row["port"]) is not int
        or not 1 <= row["port"] <= 65535
    ):
        raise ValueError("destination")
    deadline = time.monotonic() + timeout
    try:
        key = key_file(root, row["key_name"])
    except (OSError, ValueError) as exc:
        raise ProbeError("ssh_key") from exc
    host = destination(row["address"])
    addresses = [destination(t[4][0]) for t in socket.getaddrinfo(host, row["port"], type=socket.SOCK_STREAM)]
    if not addresses:
        raise ProbeError("ssh_unreachable")
    pinned, _ = public_key(row["host_key"])
    with tempfile.TemporaryDirectory() as tmp:
        known = Path(tmp) / "known_hosts"
        known.write_text("opsguard-pinned " + pinned + "\n", encoding="ascii")
        command = SSH + [
            "-oHostKeyAlias=opsguard-pinned",
            "-oUserKnownHostsFile=" + str(known),
            "-i",
            str(key),
            "-p",
            str(row["port"]),
            "-l",
            row["username"],
            "--",
            addresses[0],
            PROBES[action],
        ]
        # Name resolution may have taken seconds. Check the grant again before spawn.
        before_connect()
        raw = capture(command, deadline - time.monotonic())
        if not raw.strip():
            raise ProbeError("unsupported")
        return decode(action, raw)


# Offline validation of legacy alias fixtures. No network or private-key access.
def inventory(text):
    hosts = {}
    current = []
    for line in text.splitlines():
        words = shlex.split(re.sub(r"^\s*(\w+)\s*=\s*", r"\1 ", line), comments=True)
        if not words:
            continue
        k = words[0].lower()
        if k in ("include", "match"):
            raise ValueError("unsupported scope")
        if k == "host":
            current = [alias(x) for x in words[1:]]
            if not current:
                raise ValueError("empty host")
            for name in current:
                if name in hosts or name == LOCAL:
                    raise ValueError("duplicate or reserved")
                hosts[name] = {}
        else:
            if not current:
                raise ValueError("global options unsupported")
            for name in current:
                row = hosts[name]
                if k == "proxycommand" and k not in row:
                    row[k] = words[1:]
                    continue
                if len(words) != 2 or k in row:
                    row["invalid"] = "yes"
                else:
                    row[k] = words[1]
    return hosts


def command(hosts, target, action):
    if target not in hosts or action not in PROBES:
        raise ValueError("unknown")
    row = hosts[target]
    if set(row) - set(
        "hostname port user forwardagent proxycommand identityfile identitiesonly serveraliveinterval serveralivecountmax connecttimeout tcpkeepalive stricthostkeychecking loglevel compression addkeystoagent preferredauthentications".split()
    ):
        raise ValueError("unsupported options")
    host = row.get("hostname", "")
    user = row.get("user", "ops")
    port = row.get("port", "22")
    if not re.fullmatch("[A-Za-z0-9:][A-Za-z0-9:.-]{0,252}", host) or not re.fullmatch(
        "[a-zA-Z_][a-zA-Z0-9_-]{0,31}", user
    ):
        raise ValueError("destination")
    if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("port")
    cmd = SSH.copy()
    if "proxycommand" in row:
        a = row["proxycommand"]
        if (
            len(a) != 7
            or a[0] not in ("nc", "/usr/bin/nc")
            or a[1:4] != ["-X", "5", "-x"]
            or a[5:] != ["%h", "%p"]
        ):
            raise ValueError("proxy format")
        match = re.fullmatch(r"([a-zA-Z0-9][a-zA-Z0-9.-]{0,252}):([0-9]{1,5})", a[4])
        if not match or not 1 <= int(match[2]) <= 65535:
            raise ValueError("proxy address")
        cmd.append("-oProxyCommand=/usr/bin/nc -X 5 -x " + a[4] + " %h %p")
    if "identityfile" in row:
        raise ValueError("use managed key reference")
    return cmd + ["-p", port, "-l", user, "--", host, PROBES[action]]


def dispatch(req, hosts):
    r = validate(req)
    name = r["target"]
    a = r["action"]
    if a == "list":
        result = []
        for key in sorted(hosts):
            try:
                command(hosts, key, "health")
            except (ValueError, OSError):
                continue
            result.append(key)
        if len(result) > 32:
            raise ValueError("limit")
        return dict(aliases=result)
    if name == LOCAL or (r["incident"], a) in [("slow", "disk"), ("capacity", "health")]:
        raise ValueError("policy")
    raise ValueError("offline only")
