"""Render one-time operator instructions. Nothing in this module executes an SSH command."""

import hashlib
import re
import shlex

from django.core import signing

import remote
from ops.runtime import canonical


def authorized_line(public):
    pair, _ = remote.public_key(public)
    # Compare the requested bytes, but execute only the local literal for the matching action.
    # The target never evaluates SSH_ORIGINAL_COMMAND as shell code.
    rules = " ".join(
        f"{hashlib.sha256(cmd.encode('ascii')).hexdigest()}*) {cmd};;" for cmd in remote.PROBES.values()
    )
    forced = 'case $(printf %s "$SSH_ORIGINAL_COMMAND" | sha256sum) in ' + rules + " *) exit 126;; esac"
    if "\n" in forced or "\r" in forced:
        raise ValueError("probe")
    return 'restrict,command="' + forced.replace('"', r"\"") + '" ' + pair + " opsguard"


def commands(address, port, username, public):
    host = remote.destination(address)
    if type(port) is not int or not 1 <= port <= 65535 or not remote.USER.fullmatch(username):
        raise ValueError("target")
    line = authorized_line(public)
    checksum = hashlib.sha256(line.encode("ascii")).hexdigest()
    # POSIX shell, Linux target. Verify ownership/links before modifying an existing file.
    script = (
        "set -eu; umask 077; "
        f'[ "$(id -un)" = {username} ] || exit 1; '
        "command -v sha256sum >/dev/null; IFS= read -r row; "
        f'case $(printf %s "$row" | sha256sum) in {checksum}*) :;; *) echo "Incomplete key" >&2; exit 1;; esac; '
        'd="${HOME:?}/.ssh"; f="$d/authorized_keys"; '
        '[ ! -L "$d" ]; mkdir -p "$d"; [ ! -L "$f" ]; '
        'uid=$(id -u); [ "$(stat -c %u "$d")" = "$uid" ]; '
        'if [ -e "$f" ]; then [ -f "$f" ] && [ "$(stat -c %u:%h "$f")" = "$uid:1" ] || exit 1; fi; '
        'exec 9>>"$f"; '
        "if command -v flock >/dev/null; then flock -w 8 9; fi; "
        'pair="${row% *}"; blob="${pair##* }"; '
        'if found=$(grep -F -- "$blob" "$f"); then '
        '[ "$found" = "$row" ] || { echo "Key already exists with another policy" >&2; exit 1; }; '
        'else [ "$?" -eq 1 ] || exit 1; printf "\\n%s\\n" "$row" >&9; fi; '
        'chmod 700 "$d"; chmod 600 "$f"; '
        "for p in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_rsa_key.pub; do "
        'if [ -r "$p" ]; then read -r t b rest <"$p"; '
        'fp=$(ssh-keygen -lf "$p" -E sha256 | cut -d" " -f2); '
        'printf "%s %s %s\\n" "$t" "$b" "$fp"; exit; fi; done; '
        'echo "Key installed. Ask the host administrator for the SSH host public key."'
    )
    prefix = "printf '%s\\n' " + shlex.quote(line) + " | "
    ssh = shlex.join(
        [
            "ssh",
            "-T",
            "-oStrictHostKeyChecking=ask",
            "-oForwardAgent=no",
            "-oClearAllForwardings=yes",
            "-oUpdateHostKeys=no",
            "-p",
            str(port),
            "-l",
            username,
            "--",
            host,
            script,
        ]
    )
    return {"ssh": prefix + ssh, "console": prefix + "sh -ec " + shlex.quote(script)}


def alias_for(address):
    label = re.sub("[^A-Za-z0-9]+", "-", address).strip("-").lower()
    return ("node-" + label)[:48].rstrip("-")


def key_title(name):
    if name.startswith("og:"):
        return name[3:-33] + " · " + name[-8:]
    return name


def binding(data):
    material = [data[k] for k in ("address", "port", "username", "key_name", "host_key")]
    return hashlib.sha256(canonical(material)).hexdigest()


def confirm(data):
    return signing.dumps(binding(data), salt="opsguard.host.identity.v1")


def matches(data):
    try:
        return signing.loads(data["confirmation"], salt="opsguard.host.identity.v1", max_age=900) == binding(
            data
        )
    except (KeyError, signing.BadSignature):
        return False
