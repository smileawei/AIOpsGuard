import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.contrib.auth import get_user_model
from django.test import Client, TestCase

import remote
from ops import runtime as rt
from ops import sshkeys
from ops import transport as ipc
from panel.models import Audit, Host


def example_public():
    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)
        .decode()
    )


class Enrollment(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.owner = get_user_model().objects.create_user("admin", is_superuser=True)

    def setUp(self):
        root = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, OPSGUARD_HOME=root))
        rt.initialize(Path(root))
        rt.heartbeat("execbus/status.json", keys=[])
        self.client.force_login(self.owner)
        self.enterContext(
            patch("ops.models_api.ask", side_effect=AssertionError("No models during enrollment"))
        )
        self.enterContext(patch("remote.probe", side_effect=AssertionError("No SSH during enrollment")))
        self.enterContext(
            patch("socket.getaddrinfo", side_effect=AssertionError("No network during enrollment"))
        )
        self.ipc = self.enterContext(patch.object(ipc, "call", side_effect=self.key_server))
        self.target = {"address": "192.0.2.18", "port": "2222", "username": "monitor", "key_name": ""}
        self.public = example_public()

    def key_server(self, role, request, timeout):
        self.assertEqual(role, "keys")
        self.assertNotIn("address", request)
        self.assertNotIn("username", request)
        return ipc.key_admin(request)

    def prepare(self):
        cmd = self.client.post("/hosts/command/", self.target)
        self.assertEqual(cmd.status_code, 200, cmd.content[:120])
        result = cmd.json()
        data = self.target | dict(key_name=result["name"], host_key=self.public)
        preview = self.client.post("/hosts/identity/", data)
        self.assertEqual(preview.status_code, 200)
        return data | dict(confirmation=preview.json()["confirmation"], confirmed="on", enabled="on")

    def test_no_credentials_no_network_and_installer_flow(self):
        self.assertContains(self.client.get("/hosts/new/"), "生成安装命令")
        response = self.client.post("/hosts/command/", self.target)
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response["Cache-Control"])
        data = response.json()
        self.assertNotIn("PRIVATE", response.content.decode())
        self.assertIn(data["name"], rt.fresh("execbus/status.json")["keys"])
        self.assertIn("192.0.2.18", data["ssh"])
        self.assertIn("monitor", data["ssh"])
        self.assertIn(data["public"], data["ssh"])
        self.assertIn("restrict", data["console"])
        self.assertFalse(Host.objects.exists())
        self.target["key_name"] = data["name"]
        result = self.prepare()
        self.assertEqual(len(sshkeys.names()), 1)
        self.assertEqual(self.client.post("/hosts/new/", result).status_code, 302)
        host = Host.objects.get()
        self.assertEqual(host.key_name, data["name"])
        self.assertEqual(host.address, self.target["address"])
        listing = self.client.get("/hosts/")
        self.assertNotContains(listing, data["name"])
        self.assertContains(listing, data["label"])
        self.assertEqual(host.fingerprint, remote.public_key(self.public)[1])
        self.assertTrue(host.alias)
        self.assertEqual(rt.read("inventory/hosts.json")[host.pk]["host_key"], self.public)
        self.assertFalse(
            any(s in str(list(Audit.objects.values())) for s in (self.public, data["public"], data["ssh"]))
        )
        self.assertEqual(Audit.objects.filter(action="key_create").count(), 1)
        self.assertTrue(Audit.objects.filter(action="host_save").exists())

    def test_no_save_for_missing_acknowledgment_or_stale_confirmation(self):
        data = self.prepare()
        for change in (
            dict(address="other.example"),
            dict(port="22"),
            dict(username="other"),
            dict(confirmation="invalid"),
            dict(confirmation=""),
            dict(confirmed=""),
            dict(confirmed="no"),
            dict(confirmed="0"),
            dict(host_key=example_public()),
            dict(host_key="private"),
            dict(username=["monitor", "monitor"]),
            dict(key_name="other"),
        ):
            with self.subTest(change=change):
                response = self.client.post("/hosts/new/", data | change)
                self.assertEqual(response.status_code, 200)
                self.assertFalse(Host.objects.exists())
        with patch("django.core.signing.TimestampSigner.timestamp", return_value="0"):
            data["confirmation"] = self.client.post(
                "/hosts/identity/", self.target | dict(key_name=data["key_name"], host_key=self.public)
            ).json()["confirmation"]
        self.assertEqual(self.client.post("/hosts/new/", data).status_code, 200)
        self.assertFalse(Host.objects.exists())

    def test_invalid_paste_never_redisplays_private_material(self):
        fields = self.prepare()
        marker = "PRIVATE KEY data-only-fixture"
        for value in (marker, self.public + " " + marker, self.public + "\n" + marker):
            response = self.client.post("/hosts/new/", fields | dict(host_key=value))
            self.assertNotContains(response, marker)
            self.assertFalse(Host.objects.exists())

    def test_network_http_warns_before_copying_install_command_or_key(self):
        for url in ("/keys/", "/hosts/new/"):
            self.assertContains(self.client.get(url), "当前网页使用 HTTP")
            self.assertNotContains(self.client.get(url, secure=True), "当前网页使用 HTTP")
            self.assertNotContains(self.client.get(url, HTTP_HOST="127.0.0.1:8080"), "当前网页使用 HTTP")

    def test_identity_accepts_receipt_rejects_mismatch_or_own_public_key(self):
        identity = self.client.post("/hosts/command/", self.target).json()
        data = self.target | dict(key_name=identity["name"])
        fingerprint = remote.public_key(self.public)[1]
        res = self.client.post("/hosts/identity/", data | dict(host_key=self.public + " " + fingerprint))
        self.assertEqual(res.json()["fingerprint"], fingerprint)
        self.assertEqual(res.json()["public"], self.public)
        for invalid in (
            identity["public"],
            self.public + " SHA256:wrong",
            self.public + "\nother",
            "unknown",
        ):
            self.assertEqual(
                self.client.post("/hosts/identity/", data | dict(host_key=invalid)).status_code, 400
            )

    def test_invalid_target_and_duplicate_requests_do_not_generate_keys(self):
        for overrides in (
            {"address": "-X"},
            {"address": "invalid;id"},
            {"address": "127.0.0.1"},
            {"port": "-2"},
            {"port": "65536"},
            {"username": "invalid name"},
            {"username": "u;id"},
            {"key_name": "../key"},
            {"username": ["valid", "valid"]},
            {"command": "other"},
            {"password": "invalid"},
        ):
            self.assertEqual(self.client.post("/hosts/command/", self.target | overrides).status_code, 400)
        self.ipc.assert_not_called()
        self.assertEqual(sshkeys.names(), [])

    def test_named_key_public_lookup_and_tampered_response(self):
        self.assertEqual(self.client.post("/keys/create/", {"label": ".."}).status_code, 400)
        self.assertEqual(
            self.client.post("/keys/create/", {"label": "demo", "password": "no"}).status_code, 400
        )
        self.ipc.assert_not_called()
        created = self.client.post("/keys/create/", {"label": "demo"}).json()
        public = self.client.post("/keys/public/", {"name": created["name"]})
        self.assertEqual(public.json()["public"], created["public"])
        self.assertContains(self.client.get("/keys/"), "demo")
        self.assertContains(self.client.get("/hosts/new/", {"key": created["name"]}), created["name"])
        self.ipc.side_effect = None
        self.ipc.return_value = {"name": created["name"], "public": "invalid", "private": "sensitive-data"}
        r = self.client.post("/keys/public/", {"name": created["name"]})
        self.assertGreaterEqual(r.status_code, 400)
        self.assertNotIn("sensitive-data", r.content.decode())
        self.ipc.side_effect = rt.Blocked("unavailable")
        self.assertEqual(self.client.post("/hosts/command/", self.target).status_code, 503)

    def test_authentication_csrf_and_methods(self):
        regular = Client()
        regular.force_login(get_user_model().objects.create_user("reader"))
        csrf = Client(enforce_csrf_checks=True)
        csrf.force_login(self.owner)
        self.assertEqual(Client().get("/keys/").status_code, 302)
        for path in ("/keys/create/", "/keys/public/", "/hosts/command/", "/hosts/identity/"):
            self.assertEqual(Client().post(path).status_code, 302)
            self.assertEqual(regular.post(path).status_code, 302)
            self.assertEqual(csrf.post(path).status_code, 403)
            self.assertEqual(self.client.get(path).status_code, 405)
        self.ipc.assert_not_called()

    def test_separate_key_socket_and_storage(self):
        services = yaml.safe_load((rt.BASE / "compose.yaml").read_text())["services"]
        self.assertEqual(ipc.BUSES["keys"], "keybus")
        for name, spec in services.items():
            mounts = json.dumps(spec.get("volumes", []))
            self.assertEqual("/state/managed-ssh" in mounts, name == "executor")
            self.assertEqual("/state/keybus" in mounts, name in ("web", "executor"))
            if name == "web":
                self.assertIn("/state/keybus:ro", mounts)
                self.assertNotIn("/state/ssh", mounts)
            if name == "executor":
                self.assertIn("/state/ssh:ro", mounts)
        self.assertRaises(rt.Blocked, ipc.execute, {"action": "create", "label": "bad"})
        self.assertFalse(sshkeys.names())

    def test_disconnected_client_does_not_stop_key_or_probe_sockets(self):
        from unittest.mock import Mock

        listener = Mock()
        listener.accept.side_effect = BlockingIOError()
        handler = Mock()
        ipc._respond(listener, "keys", handler)
        handler.assert_not_called()
