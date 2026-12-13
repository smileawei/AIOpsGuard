import json
import subprocess
import unittest

import guard as g


class Test(unittest.TestCase):
    def test_targets(self):
        r = dict(target="edge", incident="check", action="health")
        for t in ["EDGE", "edge3", "node1", "lab", "123", "demo", "local"]:
            self.assertEqual(g.validate(r | dict(target=t))["target"], t.lower())
        for t in ["-o", "edge;id", "*", "a b", "root@edge", "1.2.3.4", "edge\n", "/etc", None]:
            with self.assertRaises(ValueError):
                g.validate(r | dict(target=t))
        with self.assertRaises(ValueError):
            g.validate(r | dict(command="id"))
        with self.assertRaises(ValueError):
            g.validate(r | dict(action="list"))

    def test_inventory(self):
        from remote import command, inventory

        cfg = (
            "Host EDGE edge3\n HostName 192.0.2.1\n User test\n Port 2222\nHost 123\n HostName test.example\n"
        )
        hosts = inventory(cfg)
        self.assertEqual(sorted(hosts), ["123", "edge", "edge3"])
        args = command(hosts, "edge", "health")
        self.assertIn("2222", args)
        self.assertIn("192.0.2.1", args)
        for name in ["unknown", "edge;id", "192.0.2.1"]:
            with self.assertRaises(ValueError):
                command(hosts, name, "health")
        for extra in [
            "ProxyCommand id",
            "LocalCommand id",
            "HostName -V",
            "IdentityFile /etc/passwd",
            "RemoteCommand id",
            "ForwardAgent yes",
            "Port 0",
        ]:
            with self.assertRaises(ValueError):
                command(inventory("Host edge\n " + extra), "edge", "health")
        with self.assertRaises(ValueError):
            inventory("Host *\nHost edge")
        with self.assertRaises(ValueError):
            inventory("Host edge\nHost EDGE")

    def test_real_collectors(self):
        from remote import PROBES, decode

        for a in ("health", "memory", "disk"):
            probe = PROBES[a]
            raw = subprocess.check_output(["/bin/sh", "-c", probe])
            m = decode(a, raw)
            self.assertEqual(set(m), set(g.collect(a)))
            for bad in [raw + b"junk", b"NaN", b"0" * 2048]:
                with self.assertRaises(ValueError):
                    decode(a, bad)

    def test_dispatch(self):
        import remote

        cfg = remote.inventory("Host edge\n HostName 192.0.2.1\nHost bad\n ProxyCommand id")
        self.assertEqual(
            remote.dispatch(dict(target="local", action="list", incident="check"), cfg),
            dict(aliases=["edge"]),
        )
        for t in ["bad", "unknown", "local"]:
            with self.assertRaises(ValueError):
                remote.dispatch(dict(target=t, action="health", incident="check"), cfg)
        with self.assertRaises(ValueError):
            remote.dispatch(dict(target="edge", action="disk", incident="slow"), cfg)

    def test_no_local_substitution(self):
        for a in ("health", "list"):
            p = subprocess.run(
                ["/usr/bin/python3", "-I", "guard.py", "executor"],
                input=json.dumps(
                    dict(action=a, target="edge" if a == "health" else "local", incident="check")
                ).encode(),
                capture_output=True,
            )
            self.assertNotEqual(p.returncode, 0)
            self.assertFalse(p.stdout)

    def test_response(self):
        from service import checked

        self.assertEqual(
            json.loads(checked("list", dict(aliases=["edge", "edge3"]))), dict(aliases=["edge", "edge3"])
        )
        for m in [dict(aliases=["bad;"]), dict(aliases=["edge"], key="x"), dict(aliases=["edge", "edge"])]:
            with self.assertRaises(ValueError):
                checked("list", m)

    def test_proxy(self):
        from remote import command, inventory

        config = "Host edge\n HostName 192.0.2.1\n ForwardAgent yes\n ProxyCommand nc -X 5 -x proxy.example:1080 %h %p"
        args = command(inventory(config), "edge", "health")
        self.assertIn("-oForwardAgent=no", args)
        self.assertIn("-oProxyCommand=/usr/bin/nc -X 5 -x proxy.example:1080 %h %p", args)
        for bad in ["bad;id:1080", "foo:0", "-bad:100", "a:65536", "$(id):80"]:
            with self.assertRaises(ValueError):
                command(inventory(config.replace("proxy.example:1080", bad)), "edge", "health")
        with self.assertRaises(ValueError):
            command(inventory(config + " extra"), "edge", "health")
