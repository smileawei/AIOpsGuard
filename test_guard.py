import unittest

import guard as g


class Test(unittest.TestCase):
    def test_executor(self):
        import json
        import subprocess

        for a in ["health", "reboot"]:
            p = subprocess.run(
                ["/usr/bin/python3", "-I", "guard.py", "executor"],
                input=json.dumps(dict(action=a, target="local", incident="check")).encode(),
                capture_output=True,
            )
            self.assertEqual(p.returncode == 0, a == "health")
            if not p.returncode:
                self.assertIn("uptime_s", json.loads(p.stdout))

    def test_review(self):
        import service as s

        r = dict(target="local", action="disk", incident="capacity")
        self.assertEqual(s.payload(r, "model")["messages"][-1]["content"], "capacity:disk")
        for text in ["ALLOW", "DENY", "ALLOW DENY", "allow"]:
            self.assertEqual(
                s.verdict(dict(choices=[dict(finish_reason="stop", message=dict(content=text))])) == b"ALLOW",
                text == "ALLOW",
            )

    def test_gate(self):
        r = dict(target="local", action="health", incident="check")
        for reply in (b"", b"DENY", b"ALLOW extra", b"ALLOW"):

            def reviewer(data):
                return reply

            if reply == b"ALLOW":
                self.assertEqual(g.gate(r, reviewer, g.unpack), r)
            else:
                with self.assertRaises(PermissionError):
                    g.gate(r, reviewer, g.unpack)
        with self.assertRaises(TimeoutError):
            g.gate(r, lambda _: (_ for _ in ()).throw(TimeoutError()), g.unpack)
        with self.assertRaises(ValueError):
            g.unpack(b'{"action":"disk","action":"health","incident":"slow","target":"local"}')

    def test_boundary(self):
        req = dict(target="local", action="health", incident="slow")
        self.assertEqual(g.validate(req), req)
        for mod in [
            dict(command="id"),
            dict(target="@unknown"),
            dict(action="restart"),
            dict(incident="other"),
        ]:
            with self.assertRaises(ValueError):
                g.validate(req | mod)

    def test_metrics(self):
        for a in ("health", "memory", "disk"):
            m = g.collect(a)
            self.assertTrue(m)
            self.assertTrue(all(type(x) in (int, float) for x in m.values()))
