import os
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import remote
from ops import runtime as rt
from ops import sshkeys
from panel import enrollment


class Keys(TestCase):
    def setUp(self):
        self.tmp = self.enterContext(TemporaryDirectory())
        self.root = Path(self.tmp)
        self.enterContext(mock.patch.dict(os.environ, OPSGUARD_HOME=self.tmp))
        rt.initialize(self.root)
        self.store = self.root / "managed-ssh"
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o700)
        self.key = sshkeys.request({"action": "create", "label": "edge"})
        self.name = self.key["name"]
        self.path = self.store / self.name.removeprefix("og:")

    def test_private_key_never_returned_and_unique(self):
        self.assertEqual(set(self.key), {"name", "public"})
        self.assertTrue(self.key["public"].startswith("ssh-ed25519 "))
        self.assertNotIn("PRIVATE", str(self.key))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        pub = ser.load_ssh_private_key(self.path.read_bytes(), None).public_key()
        self.assertEqual(
            pub.public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode(), self.key["public"]
        )
        self.assertIn(self.name, sshkeys.names())
        self.assertEqual(sshkeys.request({"action": "public", "name": self.name}), self.key)
        self.assertEqual(sshkeys.location(self.name), (self.store, self.path.name))
        another = sshkeys.request({"action": "create", "label": "edge"})
        self.assertNotEqual(another["name"], self.name)
        self.assertEqual(len(sshkeys.names()), 2)
        self.assertEqual(sshkeys.request({"action": "public", "name": self.name}), self.key)

    def test_create_rejects_extra_actions_paths_and_limit(self):
        for req in (
            None,
            [],
            {"action": "create", "label": "../../path"},
            {"action": "create", "label": "bad name"},
            {"action": "create", "label": "edge", "address": "host"},
            {"action": "remove", "name": self.name},
            {"action": "public", "name": "../secrets/sign"},
            {"action": "public", "name": "og:../../x"},
            {"action": "public", "name": None},
            {"action": "public", "name": self.name, "command": "health"},
        ):
            with self.subTest(req=req):
                self.assertRaises(rt.Blocked, sshkeys.request, req)
        with mock.patch.object(sshkeys, "LIMIT", 1):
            self.assertRaises(rt.Blocked, sshkeys.request, {"action": "create", "label": "edge"})
        self.assertEqual(sshkeys.names(), [self.name])

    def test_no_fallback_for_swapped_or_insecure_managed_keys(self):
        self.path.chmod(0o644)
        self.assertNotIn(self.name, sshkeys.names())
        self.assertRaises(rt.Blocked, sshkeys.location, self.name)
        self.path.chmod(0o600)
        other = sshkeys.request({"action": "create", "label": "edge"})
        other_file = self.store / other["name"].removeprefix("og:")
        self.path.write_bytes(other_file.read_bytes())
        self.assertRaises(rt.Blocked, sshkeys.location, self.name)
        self.assertRaises(rt.Blocked, sshkeys.request, {"action": "public", "name": self.name})
        self.path.unlink()
        self.path.symlink_to(other_file)
        self.assertRaises(rt.Blocked, sshkeys.location, self.name)
        self.assertNotIn(self.name, sshkeys.names())

    def test_existing_readonly_key_support_and_no_private_export(self):
        private = Ed25519PrivateKey.generate()
        filename = self.root / "ssh" / "existing"
        filename.write_bytes(
            private.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
        )
        filename.chmod(0o600)
        old = filename.read_bytes()
        pub = sshkeys.request({"action": "public", "name": "existing"})
        self.assertEqual(
            pub["public"],
            private.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode(),
        )
        self.assertEqual(sshkeys.location("existing"), (self.root / "ssh", "existing"))
        self.assertEqual(filename.read_bytes(), old)
        filename.write_bytes(b"not-a-key")
        self.assertRaises(rt.Blocked, sshkeys.request, {"action": "public", "name": "existing"})

    def test_installer_uses_validated_target_and_one_logical_line(self):
        for ip in ("192.0.2.20", "2001:db8::42", "edge.example.org"):
            cmd = enrollment.commands(ip, 2222, "monitor", self.key["public"])["ssh"]
            self.assertNotIn("\n", cmd)
            self.assertLess(len(cmd.encode()), 4096)
            self.assertNotIn("StrictHostKeyChecking=no", cmd)
            self.assertIn("StrictHostKeyChecking=ask", cmd)
            self.assertIn(self.key["public"], cmd)
            self.assertNotIn("PRIVATE", cmd)
            self.assertIn("monitor", cmd)
            self.assertIn(ip, cmd)
            self.assertIn("2222", cmd)
            subprocess.run(["/bin/sh", "-n", "-c", cmd], check=True)
        for args in (
            ("1.2.3.4; echo test", 22, "m"),
            ("edge", 22, "user@remote"),
            ("edge", 0, "a"),
            ("edge", True, "u"),
            ("edge", "22", "m"),
            ("-V", 22, "m"),
        ):
            self.assertRaises(ValueError, enrollment.commands, *args, self.key["public"])

    def run_local(self, home, *, user=None, client=False, corrupt=False, bad_grep=False):
        # Both modes run in a disposable HOME. Stub SSH in the same shell, without any network.
        user = user or subprocess.check_output(["id", "-un"], text=True).strip()
        installer = enrollment.commands("192.0.2.8", 2222, user, self.key["public"])[
            "ssh" if client else "console"
        ]
        self.assertNotIn("\n", installer)
        self.assertTrue(installer.startswith("printf "))
        host_public = self.root / "test-host.pub"
        host_public.write_text(self.host_public + "\n")
        installer = installer.replace("/etc/ssh/ssh_host_ed25519_key.pub", str(host_public))
        if corrupt:
            installer = installer.replace("restrict,command=", "command=", 1)
        if client:
            self.assertIn(" | ssh ", installer)
            installer = (
                'ssh() { [ "$1" = -T ] || exit 90; shift 5; '
                '[ "$1 $2 $3 $4 $5 $6" = "-p 2222 -l $(id -un) -- 192.0.2.8" ] || exit 91; '
                'shift 6; [ "$#" = 1 ] || exit 92; /bin/sh -c "$1"; }; ' + installer
            )
        else:
            self.assertNotIn(" | ssh ", installer)
        if bad_grep:
            grep = self.root / "grep"
            grep.write_text("#!/bin/sh\nexit 2\n")
            grep.chmod(0o700)
        return subprocess.run(
            ["/bin/sh", "-c", installer],
            env={"PATH": str(self.root) + ":/usr/bin:/bin", "HOME": str(home)},
            text=True,
            capture_output=True,
        )

    def test_client_quoting_and_interrupted_or_unreadable_input(self):
        home = self.root / "client"
        home.mkdir()
        self.host_public = self.key["public"]
        auth = home / ".ssh/authorized_keys"
        damaged = self.run_local(home, client=True, corrupt=True)
        self.assertNotEqual(damaged.returncode, 0)
        self.assertFalse(auth.exists())
        valid = self.run_local(home, client=True)
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertEqual(auth.read_text().strip(), enrollment.authorized_line(self.key["public"]))
        previous = auth.read_bytes()
        self.assertNotEqual(self.run_local(home, client=True, bad_grep=True).returncode, 0)
        self.assertEqual(auth.read_bytes(), previous)

    def test_one_command_installs_once_preserves_existing_entries_and_reports_identity(self):
        home = self.root / "home"
        home.mkdir()
        self.host_public = (
            Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)
            .decode()
        )
        auth = home / ".ssh" / "authorized_keys"
        auth.parent.mkdir()
        original = "# Do not overwrite\n" + self.host_public + " previous"
        auth.write_text(original)
        result = self.run_local(home)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(self.host_public, result.stdout)
        self.assertIn(remote.public_key(self.host_public)[1], result.stdout)
        first = auth.read_text()
        self.assertTrue(first.startswith(original + "\n"))
        self.assertEqual(first.count(self.key["public"]), 1)
        self.assertEqual(auth.stat().st_mode & 0o777, 0o600)
        self.assertEqual(auth.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.run_local(home).returncode, 0)
        self.assertEqual(auth.read_text(), first)
        self.assertIn("restrict,command=", first)
        keys = subprocess.check_output(["ssh-keygen", "-lf", str(auth)], text=True)
        self.assertIn(remote.public_key(self.key["public"])[1], keys)
        line = first.splitlines()[-1]
        forced = re.fullmatch(r'restrict,command="(.*)" ssh-ed25519 .+', line)[1].replace('\\"', '"')
        env = {"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": remote.PROBES["health"]}
        health = subprocess.check_output(["/bin/sh", "-c", forced], env=env)
        self.assertIn("cores", remote.decode("health", health))
        for unexpected in ("", "echo rejected", remote.PROBES["health"] + "; echo extra"):
            env["SSH_ORIGINAL_COMMAND"] = unexpected
            command = subprocess.run(["/bin/sh", "-c", forced], env=env, capture_output=True)
            self.assertNotEqual(command.returncode, 0)
            self.assertEqual(command.stdout, b"")

    def test_wrong_account_links_and_conflicting_key_do_not_modify_authorizations(self):
        home = self.root / "home"
        home.mkdir()
        self.host_public = self.key["public"]
        self.assertNotEqual(self.run_local(home, user="other_account_fixture").returncode, 0)
        self.assertFalse((home / ".ssh").exists())
        elsewhere = self.root / "unrelated"
        elsewhere.mkdir()
        (home / ".ssh").symlink_to(elsewhere)
        self.assertNotEqual(self.run_local(home).returncode, 0)
        self.assertFalse((elsewhere / "authorized_keys").exists())
        (home / ".ssh").unlink()
        (home / ".ssh").mkdir()
        auth = home / ".ssh/authorized_keys"
        (elsewhere / "existing").write_text("safe")
        auth.symlink_to(elsewhere / "existing")
        self.assertNotEqual(self.run_local(home).returncode, 0)
        self.assertEqual((elsewhere / "existing").read_text(), "safe")
        auth.unlink()
        auth.write_text(self.key["public"] + "\n")
        self.assertNotEqual(self.run_local(home).returncode, 0)
        self.assertEqual(auth.read_text(), self.key["public"] + "\n")
