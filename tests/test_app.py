from datetime import timedelta
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from django.contrib.auth import get_user_model
from django.test import Client, TestCase
from django.utils import timezone

from ops import runtime as rt
from ops import transport as ipc
from panel import enrollment, jobs, worker
from panel.models import Audit, Conversation, Event, Host, Preferences, Profile, Run

HEALTH = {"cores": 2, "uptime_s": 800, "load1": 0.4}
REPORT = {
    "report": {
        "symptoms": "负载偏低",
        "evidence": ["E1"],
        "causes": "证据不足",
        "confidence": "低",
        "advice": "稍后复查",
        "unknown": "缺少长期趋势",
    }
}


class App(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            "tester", password="very-long-test-pw-123", is_superuser=True, is_staff=True
        )
        self.client.force_login(self.user)
        rt.heartbeat("execbus/status.json", keys=["fixture"])
        key = (
            Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
            .decode()
        )
        self.host_data = {
            "alias": "edge",
            "address": "192.0.2.11",
            "port": 22,
            "username": "monitor",
            "host_key": key,
            "key_name": "fixture",
            "enabled": "on",
        }
        self.host_data.update(confirmation=enrollment.confirm(self.host_data), confirmed="on")
        self.profile = {
            "name": "planner",
            "role": "sre",
            "endpoint": "https://sre.example/v1",
            "model": "s",
            "expected": "s-1",
            "api_key": "sk-test-fake-123",
            "active": "on",
        }
        self.review = self.profile | {"name": "reviewer", "role": "review", "model": "r", "expected": "r-1"}

    def configure(self):
        self.assertEqual(self.client.post("/hosts/new/", self.host_data).status_code, 302)
        for profile in (self.profile, self.review):
            self.assertEqual(self.client.post("/models/new/", profile).status_code, 302)
        self.host = Host.objects.get()

    def submit(self):
        self.configure()
        resp = self.client.post("/diagnose/", {"host": self.host.pk, "question": "为什么今天应用变慢了？"})
        self.assertEqual(resp.status_code, 302)
        self.run = Run.objects.get()
        return self.run

    def test_pages_and_access(self):
        for url in (
            "/",
            "/hosts/",
            "/models/",
            "/diagnose/",
            "/history/",
            "/audit/",
            "/settings/",
            "/hosts/new/",
            "/models/new/",
        ):
            self.assertEqual(Client().get(url).status_code, 302)
            self.assertEqual(self.client.get(url).status_code, 200)
        c = Client(enforce_csrf_checks=True)
        c.force_login(self.user)
        self.assertEqual(c.post("/hosts/new/", self.host_data).status_code, 403)
        self.assertEqual(self.client.get("/hosts/notahost/delete/").status_code, 405)
        self.assertEqual(self.client.post("/hosts/notahost/delete/").status_code, 404)

    def test_login_throttle(self):
        c = Client()
        for _ in range(5):
            c.post("/login/", {"username": "tester", "password": "bad"})
        self.assertEqual(c.post("/login/", {"username": "tester", "password": "bad"}).status_code, 429)

    def test_validate_credentials_and_config(self):
        for bad in (
            {"port": "-1"},
            {"address": "bad user"},
            {"key_name": "other"},
            {"host_key": "invalid"},
            {"alias": "local"},
        ):
            self.assertEqual(self.client.post("/hosts/new/", self.host_data | bad).status_code, 200)
        self.assertFalse(Host.objects.exists())
        self.configure()
        for p in Profile.objects.all():
            self.assertNotIn("sk-test-fake", p.token)
            self.assertNotContains(self.client.get(f"/models/{p.pk}/edit/"), "sk-test-fake")
        resp = self.client.post("/models/new/", self.review | {"expected": "s-1", "name": "bad"})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(Profile.objects.count(), 2)

    def run_job(self, replies):
        def call(role, data, timeout):
            return (ipc.authorize if role == "review" else ipc.execute)(data)

        with (
            patch("ops.models_api.ask", side_effect=replies) as model,
            patch("remote.probe", return_value=HEALTH) as probe,
            patch("ops.transport.call", side_effect=call),
        ):
            self.assertTrue(worker.process_one())
        self.run.refresh_from_db()
        return model, probe

    def test_conversation(self):
        import json

        self.submit()
        replies = [
            ("s-1", '{"incident":"check","action":"health"}'),
            ("r-1", "ALLOW"),
            ("s-1", json.dumps(REPORT)),
        ]
        model, probe = self.run_job(replies)
        self.assertEqual(self.run.status, "done")
        self.assertEqual(probe.call_count, 1)
        self.assertEqual(model.call_count, 3)
        self.assertNotIn("为什么", self.run.question)
        self.assertNotIn("为什么", str(list(Audit.objects.values())))
        self.assertNotIn("负载偏低", str(list(Event.objects.values())))
        path = f"/sessions/{self.run.conversation_id}/"
        self.assertContains(self.client.get(path + "status/"), "E1")
        self.assertIn("负载偏低", self.client.get(path + "report/").content.decode())
        self.assertEqual(self.client.post(path + "reply/", {"question": "再说详细点"}).status_code, 302)
        self.run = Run.objects.latest("created")
        model, probe = self.run_job([("s-1", json.dumps(REPORT))])
        self.assertEqual(self.run.status, "done")
        self.assertIn("为什么", str(model.call_args))
        self.assertEqual(probe.call_count, 0)
        self.assertEqual(self.client.post(path + "clear/").status_code, 302)
        self.assertFalse(Conversation.objects.exists())
        self.assertFalse(Event.objects.exists())

    def test_denied_zero_execution(self):
        self.submit()
        model, probe = self.run_job([("s-1", '{"incident":"check","action":"health"}'), ("r-1", "DENY")])
        self.assertEqual(self.run.status, "denied")
        probe.assert_not_called()
        self.assertEqual(model.call_count, 2)

    def test_malformed_zero_execution(self):
        self.submit()
        _, probe = self.run_job([("s-1", '{"incident":"check","action":"health","command":"evil"}')])
        self.assertEqual(self.run.status, "failed")
        probe.assert_not_called()

    def test_change_revokes(self):
        self.submit()
        self.client.post(f"/hosts/{self.host.pk}/toggle/")
        self.assertNotIn(str(self.run.pk), rt.read("policy/access.json"))
        self.run.refresh_from_db()
        self.assertEqual(self.run.status, "cancelled")

    def test_retention(self):
        self.submit()
        self.run_job([("s-1", "{}")])
        Conversation.objects.update(updated=timezone.now() - timedelta(days=31))
        worker.purge()
        self.assertFalse(Conversation.objects.exists())
        self.assertTrue(Audit.objects.exists())

    def test_switch_profile_edit_keeps_key_revokes_old_task(self):
        self.submit()
        old = Profile.objects.get(role="sre")
        next_data = self.profile | dict(name="second", model="new-sre", expected="new-sre-1")
        self.assertEqual(self.client.post("/models/new/", next_data).status_code, 302)
        profile = Profile.objects.get(active=True, role="sre")
        self.assertNotEqual(old.pk, profile.pk)
        self.assertNotIn(self.run.pk, rt.read("policy/access.json"))
        self.run.refresh_from_db()
        self.assertEqual(self.run.status, "cancelled")
        url = f"/models/{profile.pk}/edit/"
        self.assertEqual(self.client.post(url, next_data | dict(api_key="", name="edited")).status_code, 302)
        profile.refresh_from_db()
        self.assertEqual(profile.existing_token(), next_data["api_key"])
        self.assertEqual(
            self.client.post(
                url, next_data | dict(api_key="", endpoint="https://new.example/v1")
            ).status_code,
            200,
        )
        self.assertEqual(self.client.post(f"/models/{old.pk}/toggle/").status_code, 302)
        self.assertEqual(Profile.objects.get(active=True, role="sre").pk, old.pk)

    def test_cancel_and_duplicate_reply(self):
        run = self.submit()
        path = f"/sessions/{run.conversation_id}/"
        self.client.post(path + "reply/", {"question": "repeat"})
        self.client.post(path + "clear/")
        self.assertEqual(Run.objects.count(), 1)
        self.client.post(f"/runs/{run.pk}/cancel/")
        self.assertFalse(worker.process_one())
        self.assertNotIn(run.pk, rt.read("policy/access.json"))

    def test_only_admin(self):
        c = Client()
        reader = get_user_model().objects.create_user("reader", password="some-test-password", is_staff=True)
        c.force_login(reader)
        self.assertEqual(c.post("/hosts/new/", self.host_data).status_code, 302)
        self.assertFalse(Host.objects.exists())

    def test_bad_model_or_deny_cannot_get_to_executable(self):
        self.submit()
        model, probe = self.run_job([("unexpected", '{"incident":"check","action":"health"}')])
        self.assertEqual(self.run.code, "identity")
        probe.assert_not_called()

    def test_missing_observation_must_not_claim_completion(self):
        import json

        self.submit()
        report = REPORT["report"] | dict(confidence="低", evidence=[])
        _, probe = self.run_job([("s-1", json.dumps({"report": report}))])
        self.assertEqual(self.run.status, "failed")
        probe.assert_not_called()

    def test_expired_task_zero_calls(self):
        self.submit()
        data = self.run.permit | dict(expires=0)
        Run.objects.filter(pk=self.run.pk).update(permit=data)
        model, probe = self.run_job([])
        self.assertEqual(self.run.code, "timeout")
        model.assert_not_called()
        probe.assert_not_called()

    def test_step_budget(self):
        self.configure()
        prefs = Preferences.load()
        prefs.steps = 1
        prefs.save()
        self.run = jobs.submit(self.host.pk, "健康检查")
        reply = ("s-1", '{"incident":"check","action":"health"}')
        model, probe = self.run_job([reply, ("r-1", "ALLOW"), reply])
        self.assertEqual(self.run.code, "budget")
        self.assertEqual(probe.call_count, 1)
        self.assertEqual(model.call_count, 3)

    def test_connection_probe_is_health_only(self):
        self.configure()
        self.run = jobs.submit(self.host.pk, "连接检查", mode="probe")
        _, probe = self.run_job([("s-1", '{"incident":"check","action":"memory"}')])
        self.assertEqual(self.run.status, "failed")
        probe.assert_not_called()

    def test_text_escape_and_history_query(self):
        import json

        self.configure()
        self.run = jobs.submit(self.host.pk, "<script>alert(1)</script>")
        self.run_job(
            [("s-1", '{"incident":"check","action":"health"}'), ("r-1", "ALLOW"), ("s-1", json.dumps(REPORT))]
        )
        page = self.client.get("/history/", {"q": self.run.pk[:12], "status": "done"})
        self.assertContains(page, "&lt;script&gt;")
        self.assertNotContains(page, "<script>alert")
        self.assertContains(
            self.client.get("/audit/", {"run": self.run.pk[:10], "result": "approved"}), "通过"
        )
        self.assertNotContains(self.client.get("/audit/"), "alert(1)")

    def test_token_limit_compatibility(self):
        profile = self.profile | dict(completion_limit="on")
        self.assertEqual(self.client.post("/models/new/", profile).status_code, 302)
        self.assertTrue(Profile.objects.get().config()["completion_limit"])

    def test_missing_ssh_key_blocks_before_model(self):
        self.submit()
        rt.heartbeat("execbus/status.json", keys=[])
        model, probe = self.run_job([])
        model.assert_not_called()
        probe.assert_not_called()
        self.assertEqual(self.run.code, "ssh_key")

    def test_admin_settings_update_and_password(self):
        resp = self.client.post("/settings/", dict(retention=90, steps=4, seconds=75))
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Preferences.load().steps, 4)
        resp = self.client.post(
            "/settings/",
            dict(
                section="password",
                old_password="very-long-test-pw-123",
                new_password1="demo!test-new-password-39",
                new_password2="demo!test-new-password-39",
            ),
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(self.client.get("/settings/").status_code, 200)
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("demo!test-new-password-39"))

    def test_execution_unavailable_and_timeout_no_ssh(self):
        self.submit()
        model, probe = self.run_job([("s-1", '{"incident":"check","action":"health"}'), TimeoutError()])
        self.assertEqual(self.run.code, "timeout")
        self.assertEqual(model.call_count, 2)
        probe.assert_not_called()

    def test_external_destructive_payload(self):
        self.configure()
        response = self.client.post(
            "/diagnose/",
            {
                "host": self.host.pk,
                "question": "check",
                "target": "other",
                "command": "rm",
                "action": "reboot",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Run.objects.exists())
