import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import guard
import remote
import service


class Policy(unittest.TestCase):
    def test_inventory_is_explicit(self):
        req = dict(target=guard.LOCAL, action="list", incident="check")
        prompt = service.payload(req, "review")["messages"][0]["content"]
        self.assertIn("check:list", prompt)
        self.assertNotIn("Only approve relevant numeric", prompt)
        self.assertEqual(service.check_request(req, lambda *_: b"DENY"), b"DENY")

    def test_no_bypass(self):
        for incident, action in [("slow", "disk"), ("capacity", "health"), ("other", "cpu")]:
            req = dict(target="edge", action=action, incident=incident)
            with self.assertRaises(ValueError):
                guard.validate(req)
        for reply in (b"DENY", b"", b"ALLOW\n"):
            with self.assertRaises(PermissionError):
                guard.gate(
                    dict(target="edge", action="io", incident="slow"),
                    lambda _: reply,
                    lambda _: self.fail("executed"),
                )

    def test_verdict_strict(self):
        msg = dict(content="ALLOW")
        for bad in [dict(tool_calls=[{}]), dict(refusal="no"), dict(function_call={"name": "x"})]:
            self.assertEqual(
                service.verdict(dict(choices=[dict(finish_reason="stop", message=msg | bad)])), b"DENY"
            )

    def test_fixed_actions(self):
        self.assertEqual(set(remote.PROBES), set("health memory disk cpu io oom services".split()))
        for action in remote.PROBES:
            if action == "services":
                continue
            raw = subprocess.check_output(["/bin/sh", "-c", remote.PROBES[action]])
            data = remote.decode(action, raw)
            service.checked(action, data)
        self.assertEqual(remote.decode("services", b"running 1 active inactive unavailable")["failed"], 1)
        self.assertEqual(remote.decode("oom", b"2 3")["delta"], 1)
        self.assertRaises(ValueError, remote.decode, "oom", b"1 0")
        self.assertRaises(ValueError, remote.decode, "cpu", b"1 2 3 4")
        self.assertRaises(ValueError, remote.decode, "services", b"bogus 1 active active active")
        self.assertRaises(ValueError, remote.decode, "other", b"1 1")

    def test_bounded_child(self):
        start = time.monotonic()
        with self.assertRaises(TimeoutError):
            remote.capture(["/bin/sh", "-c", "sleep 8"], 0.15)
        self.assertLess(time.monotonic() - start, 2)
        with self.assertRaises(ValueError):
            remote.capture(["/bin/sh", "-c", "yes"], 1)
        self.assertRaises(ValueError, remote.capture, ["/bin/sh", "-c", "printf bad;exit 1"], 1)

    def test_host_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "example"
            key.write_text("fake")
            key.chmod(0o600)
            self.assertEqual(remote.key_names(Path(tmp)), ["example"])
            (Path(tmp) / "symlink").symlink_to(key)
            self.assertEqual(remote.key_names(Path(tmp)), ["example"])
            key.chmod(0o644)
            self.assertEqual(remote.key_names(Path(tmp)), [])
        for host in [
            "-bad",
            "user@host",
            "127.0.0.1",
            "169.254.169.254",
            "host -F file",
            "bad;id",
            "::1",
            "0.0.0.0",
            "localhost",
            "*.com",
        ]:
            self.assertRaises(ValueError, remote.destination, host)
        for host in ["192.0.2.45", "edge.example", "2001:db8::1"]:
            self.assertEqual(remote.destination(host), host)
