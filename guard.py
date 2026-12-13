"""Shared, deny-by-default operation policy. No transport is selected here."""

import json
import os
import re
import shutil
from pathlib import Path

LOCAL = "local"
ACTIONS = ("health", "cpu", "memory", "disk", "io", "oom", "services")
POLICY = {
    "check": ACTIONS + ("list",),
    "slow": ("health", "cpu", "memory", "io", "oom", "services"),
    "capacity": ("disk", "memory", "io", "oom"),
}


def unique_json(data):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate")
        return dict(pairs)

    def reject(_):
        raise ValueError("constant")

    return json.loads(data, object_pairs_hook=unique, parse_constant=reject)


def unpack(data):
    if len(data) > 512:
        raise ValueError("size")
    return validate(unique_json(data.decode("ascii")))


def gate(r, reviewer, execute):
    data = json.dumps(validate(r), sort_keys=True).encode("ascii")
    if reviewer(data) != b"ALLOW":
        raise PermissionError("denied")
    return execute(data)


def alias(s):
    if type(s) is not str or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", s):
        raise ValueError("alias")
    return s.lower()


def validate(r):
    if type(r) is not dict or set(r) != {"target", "action", "incident"}:
        raise ValueError("schema")
    target = alias(r["target"])
    if type(r["incident"]) is not str or r["action"] not in POLICY.get(r["incident"], ()):
        raise ValueError("policy")
    if r["action"] == "list" and target != LOCAL:
        raise ValueError("list")
    return r | dict(target=target)


def collect(action):
    """Local regression harness. The Compose executor never calls this."""
    if action == "health":
        return dict(
            load1=os.getloadavg()[0],
            uptime_s=int(float(Path("/proc/uptime").read_text().split()[0])),
            cores=sum(1 for s in Path("/proc/stat").read_text().splitlines() if re.match(r"cpu\d+ ", s)),
        )
    if action == "disk":
        disk, fs = shutil.disk_usage("/"), os.statvfs("/")
        return dict(total_bytes=disk.total, free_bytes=disk.free, inodes=fs.f_files, free_inodes=fs.f_favail)
    if action == "memory":
        return {
            line.split(":")[0]: int(line.split()[1])
            for line in Path("/proc/meminfo").read_text().splitlines()
            if line.startswith(("MemTotal:", "MemAvailable:", "SwapFree:", "SwapTotal:"))
        }
    raise ValueError("policy")


if __name__ == "__main__":
    import sys

    try:
        r = unpack(sys.stdin.buffer.read(513))
        if sys.argv[1:] != ["executor"] or r["target"] != LOCAL:
            raise ValueError("local only")
        print(json.dumps(collect(r["action"])))
    except (OSError, ValueError, IndexError):
        sys.exit(1)
