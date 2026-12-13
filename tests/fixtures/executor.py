"""Test-only command running with network_mode: none."""

import sys
import time
from pathlib import Path

sys.path.insert(0, "/app")
import remote
from ops import transport

ANSWERS = {
    "health": b"5.22 432010 4",
    "cpu": b"1 1 3 20 3 1 1 0 65 1 23 30 9 1 1 0",
    "memory": b"8388608 4294252 1024 1024",
    "disk": b"1048576 512000 100 80",
    "services": b"running 0 active inactive active",
    "io": b"1230 4500 0.18",
    "oom": b"0 0",
}


def simulated_ssh(argv, timeout):
    assert 0 < timeout <= 9
    assert argv[0] == "/usr/bin/ssh" and argv[-2] == "192.0.2.11"
    assert "-oStrictHostKeyChecking=yes" in argv and "-oIdentitiesOnly=yes" in argv
    identity = Path(argv[argv.index("-i") + 1])
    assert identity.parent == Path("/state/managed-ssh")
    assert identity.stat().st_mode & 0o777 == 0o600
    known = next(i.split("=", 1)[1] for i in argv if i.startswith("-oUserKnownHostsFile="))
    assert Path(known).read_text().startswith("opsguard-pinned ssh-ed25519 ")
    action = next(k for k, v in remote.PROBES.items() if v == argv[-1])
    with open("/state/execdb/probes.txt", "a") as f:
        print(action, file=f)
    time.sleep(0.2)
    return ANSWERS[action]


remote.capture = simulated_ssh
transport.serve("execute")
