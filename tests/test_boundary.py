"""Run in the project venv, isolated from all machine configuration."""

import json
import os
import socket
import time
import uuid
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

from ops import models_api as api
from ops import runtime as rt
from ops import transport as ipc


class Boundary(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = mock.patch.dict(os.environ, OPSGUARD_HOME=tmp.name, OPSGUARD_SECRETS=tmp.name + "/secrets")
        env.start()
        self.addCleanup(env.stop)
        rt.initialize(Path(tmp.name))
        self.job = uuid.uuid4().hex
        self.profile = {
            "id": "m",
            "role": "review",
            "revision": "rev1",
            "endpoint": "https://review.example/v1",
            "internal": False,
            "model": "r",
            "expected": "r-v2",
        }
        self.profile["token"] = rt.seal("review", "example", "profile:m:rev1")
        self.grant = {
            "id": self.job,
            "source": "web",
            "thread": uuid.uuid4().hex,
            "alias": "app",
            "host": "hid",
            "host_rev": "hrev",
            "sre": "s-v3",
            "review": "r-v2",
            "sre_rev": "srev",
            "review_rev": "rev1",
            "expires": int(time.time()) + 120,
            "limit": 4,
            "mode": "diagnose",
        }
        self.proposal = {"run": self.job, "step": 1, "incident": "slow", "action": "memory", "model": "s-v3"}
        rt.publish("policy/access.json", {self.job: self.grant})
        rt.publish("reviewcfg/profile.json", self.profile)
        rt.publish(
            "inventory/hosts.json", {"hid": {"revision": "hrev", "alias": "app", "key_name": "fixture"}}
        )
        rt.publish("activity/live.json", self.proposal)
        self.real_ask = api.ask
        patch = mock.patch.object(api, "ask", return_value=("r-v2", "ALLOW"))
        self.ask = patch.start()
        self.addCleanup(patch.stop)

    def test_encryption(self):
        token = self.profile["token"]
        self.assertNotIn("example", token)
        self.assertEqual(rt.open_seal("review", token, "profile:m:rev1"), "example")
        for role, context in (("sre", "profile:m:rev1"), ("review", "profile:m:rev2")):
            with self.assertRaises(rt.Blocked):
                rt.open_seal(role, token, context)

    def test_review_execution_and_replay(self):
        ticket = ipc.authorize(self.proposal)
        with mock.patch(
            "remote.probe", return_value={"MemTotal": 10, "MemAvailable": 2, "SwapTotal": 0, "SwapFree": 0}
        ) as probe:
            self.assertRaises(rt.Blocked, ipc.execute, ticket | {"signature": "forged"})
            self.assertEqual(ipc.execute(ticket)["MemTotal"], 10)
            self.assertRaises(rt.Blocked, ipc.execute, ticket)
            self.assertRaises(rt.Blocked, ipc.authorize, self.proposal)
            self.assertEqual(probe.call_count, 1)
            self.assertEqual(self.ask.call_count, 1)

    def test_missing_identity_cannot_reach_probe(self):
        ticket = ipc.authorize(self.proposal)
        rt.publish("inventory/hosts.json", {"hid": {"revision": "hrev", "alias": "app"}})
        with mock.patch("remote.probe") as probe:
            self.assertRaises(rt.Blocked, ipc.execute, ticket)
            probe.assert_not_called()

    def test_expiry_and_revocation(self):
        ticket = ipc.authorize(self.proposal)
        with mock.patch("remote.probe") as probe:
            with mock.patch("time.time", return_value=time.time() + 60):
                self.assertRaises(rt.Blocked, ipc.execute, ticket)
            rt.publish("policy/access.json", {})
            self.assertRaises(rt.Blocked, ipc.execute, ticket)
            probe.assert_not_called()

    def test_rejects_invalid_origin_identity_and_scope(self):
        for change in (
            dict(model="r-v2"),
            dict(model=None),
            dict(target="other"),
            dict(step=99),
            dict(step=True),
            dict(action="disk"),
        ):
            req = self.proposal | change
            rt.publish("activity/live.json", req)
            self.assertRaises(rt.Blocked, ipc.authorize, req)
        rt.publish("activity/live.json", self.proposal)
        for change in (dict(source="telegram"), dict(review="s-v3"), dict(mode="probe"), dict(expires=0)):
            rt.publish("policy/access.json", {self.job: self.grant | change})
            self.assertRaises(rt.Blocked, ipc.authorize, self.proposal)
        self.ask.assert_not_called()

    def test_config_change_during_review(self):
        def revoke(*args, **kwargs):
            rt.publish("policy/access.json", {})
            return "r-v2", "ALLOW"

        self.ask.side_effect = revoke
        self.assertRaises(rt.Blocked, ipc.authorize, self.proposal)

    def test_denial_final(self):
        self.ask.return_value = ("r-v2", "DENY")
        self.assertRaises(rt.Blocked, ipc.authorize, self.proposal)
        self.ask.return_value = ("r-v2", "ALLOW")
        self.assertRaises(rt.Blocked, ipc.authorize, self.proposal)
        self.assertEqual(self.ask.call_count, 1)

    def test_endpoint(self):
        for url in (
            "http://public.example/v1",
            "https://user@api.example/v1",
            "https://localhost/v1",
            "https://169.254.169.254",
            "https://api.example/v1?key=x",
            "https://example.com/%2f",
            "https://foo/../bar",
            "https://api.example#evil",
        ):
            self.assertRaises(ValueError, api.endpoint, url, False)
        self.assertEqual(
            api.endpoint("http://host.docker.internal:9900/v1/", True), "http://host.docker.internal:9900/v1"
        )
        with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, 0, ("127.0.0.1", 443))]):
            self.assertRaises(rt.Blocked, api.resolved, "api.example", 443, False)
        for bad in ("0.0.0.0", "10.0.0.3", "::1", "169.254.169.254", "::ffff:127.0.0.1"):
            with mock.patch("socket.getaddrinfo", return_value=[(0, 0, 0, 0, (bad, 443))]):
                self.assertRaises(rt.Blocked, api.resolved, "api.example", 443, False)

    def test_api_identity_and_single_choice(self):
        from ops.models_api import parse

        message = {"content": "ALLOW"}
        c = {"finish_reason": "stop", "message": message}
        val = {"model": "r-v2", "choices": [c]}
        self.assertEqual(parse(self.profile, json.dumps(val).encode()), ("r-v2", "ALLOW"))
        for resp in (
            val | dict(model="r"),
            val | dict(choices=[c, c]),
            val | dict(choices=[c | dict(finish_reason="length")]),
            val | dict(choices=[c | dict(message=message | dict(tool_calls=[{}]))]),
        ):
            self.assertRaises(rt.Blocked, parse, self.profile, json.dumps(resp).encode())

    def test_unavailable_does_not_poison_next_approved_step(self):
        from remote import ProbeError

        ticket = ipc.authorize(self.proposal)
        with mock.patch("remote.probe", side_effect=ProbeError("unsupported")):
            with self.assertRaises(rt.Blocked) as caught:
                ipc.execute(ticket)
        self.assertEqual(caught.exception.code, "unsupported")
        step2 = self.proposal | dict(step=2, action="health")
        rt.publish("activity/live.json", step2)
        with mock.patch("remote.probe", return_value={"load1": 2, "uptime_s": 3, "cores": 1}):
            self.assertEqual(ipc.execute(ipc.authorize(step2))["cores"], 1)

    def test_invalid_permit_and_revision(self):
        ticket = ipc.authorize(self.proposal)
        rt.publish("inventory/hosts.json", {"hid": {"revision": "changed", "alias": "app"}})
        with mock.patch("remote.probe") as probe:
            self.assertRaises(rt.Blocked, ipc.execute, ticket)
            rt.publish(
                "inventory/hosts.json", {"hid": {"revision": "hrev", "alias": "app", "key_name": "fixture"}}
            )
            rt.publish("activity/live.json", self.proposal | dict(action="cpu"))
            self.assertRaises(rt.Blocked, ipc.execute, ticket)
            probe.assert_not_called()

    def test_cancel_while_resolving_does_not_connect(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        public = (
            Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
            .decode()
        )
        key = rt.root() / "ssh/fixture"
        key.write_text("stub")
        key.chmod(0o600)
        row = dict(
            revision="hrev",
            alias="app",
            username="reader",
            address="host.example",
            port=22,
            key_name="fixture",
            host_key=public,
        )
        rt.publish("inventory/hosts.json", {"hid": row})
        ticket = ipc.authorize(self.proposal)

        def cancel(*a, **kw):
            rt.publish("policy/access.json", {})
            return [(0, 0, 0, 0, ("192.0.2.8", 22))]

        with (
            mock.patch("socket.getaddrinfo", side_effect=cancel),
            mock.patch("remote.capture", return_value=b"100 5 3 10") as capture,
        ):
            self.assertRaises(rt.Blocked, ipc.execute, ticket)
            capture.assert_not_called()

    def test_size_limit(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(b"x" * 8193)
            left.shutdown(socket.SHUT_WR)
            self.assertRaises(rt.Blocked, ipc.receive, right)

    def test_request_exactly_once(self):
        data = json.dumps(
            {"model": "s-v3", "choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]}
        ).encode()
        p = self.profile | dict(
            role="sre", model="s", expected="s-v3", token=rt.seal("sre", "auth-secret", "profile:m:rev1")
        )
        # The setup replaces the network function to exercise the IPC boundary.
        from ops.models_api import endpoint

        self.assertEqual(endpoint(p["endpoint"], False), p["endpoint"])
        live = self.real_ask
        with (
            mock.patch("ops.models_api.resolved", return_value="93.184.216.34"),
            mock.patch("urllib3.HTTPSConnectionPool") as factory,
        ):
            call = factory.return_value.urlopen
            resp = call.return_value
            resp.status = 200
            resp.headers = {}
            resp.read.return_value = data
            self.assertEqual(live(p, []), ("s-v3", "ok"))
            self.assertFalse(call.call_args.kwargs["redirect"])
            self.assertFalse(call.call_args.kwargs["retries"])
            self.assertEqual(call.call_count, 1)
            self.assertEqual(factory.call_args.args[0], "93.184.216.34")
            self.assertEqual(factory.call_args.kwargs["assert_hostname"], "review.example")
            for status in [301, 302, 429, 500, 503]:
                resp.status = status
                call.reset_mock()
                self.assertRaises(rt.Blocked, live, p, [])
                self.assertEqual(call.call_count, 1)
            resp.status = 200
            resp.read.return_value = b"x" * 131073
            self.assertRaises(rt.Blocked, live, p, [])

    def test_token_parameter(self):
        with (
            mock.patch("ops.models_api.resolved", return_value="93.184.216.34"),
            mock.patch("urllib3.HTTPSConnectionPool") as factory,
        ):
            call = factory.return_value.urlopen
            call.return_value.status = 429
            self.assertRaises(
                rt.Blocked, self.real_ask, self.profile | {"completion_limit": True}, [], max_tokens=123
            )
            body = json.loads(call.call_args.kwargs["body"])
            self.assertEqual(body["max_completion_tokens"], 123)
            self.assertNotIn("max_tokens", body)
            self.assertEqual(call.call_count, 1)

    def test_header_boundaries(self):
        for url in (
            "http://[::1]:9090",
            "http://[fd00:ec2::254]/",
            "https://168.63.129.16/",
            "https://example.com:",
            "https://metadata.google.internal/v1",
        ):
            for internal in (True, False):
                with self.subTest(url=url, internal=internal):
                    self.assertRaises(ValueError, api.endpoint, url, internal)
