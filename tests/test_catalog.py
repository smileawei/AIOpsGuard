import json
from unittest.mock import patch

import urllib3
from django.contrib.auth import get_user_model
from django.test import Client, SimpleTestCase, TestCase

from ops import models_api as api
from ops.runtime import Blocked
from panel.models import Audit, Profile


class ModelCatalog(SimpleTestCase):
    def setUp(self):
        self.dns = self.enterContext(patch("ops.models_api.resolved", return_value="93.184.216.34"))
        self.pool = self.enterContext(patch("urllib3.HTTPSConnectionPool"))
        self.call = self.pool.return_value.urlopen
        self.resp = self.call.return_value
        self.resp.status = 200
        self.resp.headers = {}

    def fetch(self):
        return api.list_models("https://api.openai.com/v1", False, "sample-private-token")

    def test_pinned_get_returns_only_model_ids_newest_first(self):
        self.resp.read.return_value = json.dumps(
            {
                "data": [
                    {"id": "model-v1", "created": 111},
                    {"id": "lab/edge:example", "created": 126, "extra": "ignored"},
                    {"id": "lab/edge:example", "created": 122},
                    {"id": "alpha"},
                    {"id": "model-v2", "created": 118},
                    {"id": "bad\nvalue"},
                    {"id": "<html>"},
                    {"id": "sample-private-token"},
                    {"id": "echo-sample-private-token"},
                    {"id": "b" * 161},
                    {"id": None},
                ]
            }
        ).encode()
        self.assertEqual(self.fetch(), ["lab/edge:example", "model-v2", "model-v1", "alpha"])
        self.dns.assert_called_once_with("api.openai.com", 443, False)
        self.assertEqual(self.pool.call_args.args[0], "93.184.216.34")
        self.assertEqual(self.pool.call_args.kwargs["assert_hostname"], "api.openai.com")
        self.assertEqual(self.call.call_count, 1)
        self.assertEqual(self.call.call_args.args, ("GET", "/v1/models"))
        options = self.call.call_args.kwargs
        self.assertFalse(options["redirect"])
        self.assertFalse(options["retries"])
        self.assertIsNone(options.get("body"))
        self.assertEqual(options["headers"]["Authorization"], "Bearer sample-private-token")
        self.assertEqual(self.resp.read.call_args.args, (api.MAX_CATALOG + 1,))
        self.resp.close.assert_called_once()

    def test_denies_malformed_or_unbounded_lists(self):
        for body in (
            b'{"data":[]}',
            b'{"data":{"id":"x"}}',
            b'{"data":[],"data":[{"id":"other"}]}',
            b'{"data":[{"id":"a","id":"b"}]}',
            b'{"data":[{"id":"<script>"}]}',
            b"unexpected",
            b"\xff",
            b"[]",
            b"x" * (api.MAX_CATALOG + 1),
            json.dumps({"data": [{"id": "item"}] * (api.MAX_MODELS + 1)}).encode(),
        ):
            self.resp.read.return_value = body
            with self.assertRaises(Blocked):
                self.fetch()
        self.resp.headers = {"Content-Encoding": "gzip"}
        with self.assertRaises(Blocked):
            self.fetch()

    def test_failure_mapping_no_redirect_or_fallback_chat(self):
        for status, code in (
            (301, "model_http"),
            (302, "model_http"),
            (401, "model_key"),
            (403, "model_key"),
            (404, "catalog_unsupported"),
            (429, "rate"),
            (500, "model_http"),
        ):
            self.resp.status = status
            self.call.reset_mock()
            with self.assertRaises(Blocked) as error:
                self.fetch()
            self.assertEqual(error.exception.code, code)
            self.call.assert_called_once()
            self.assertEqual(self.call.call_args.args[0], "GET")
        self.call.side_effect = urllib3.exceptions.TimeoutError()
        with self.assertRaises(Blocked) as error:
            self.fetch()
        self.assertEqual(error.exception.code, "timeout")

    def test_private_custom_endpoint_anonymous_and_public_http_rejected(self):
        with patch("urllib3.HTTPConnectionPool") as pool:
            result = pool.return_value.urlopen.return_value
            result.status = 200
            result.headers = {}
            result.read.return_value = b'{"data":[{"id":"local-a"}]}'
            self.dns.return_value = "192.168.0.9"
            self.assertEqual(api.list_models("http://modelstub:9088/v1/", True, ""), ["local-a"])
            self.assertNotIn("Authorization", pool.return_value.urlopen.call_args.kwargs["headers"])
            self.dns.assert_called_once_with("modelstub", 9088, True)
            with self.assertRaises((ValueError, Blocked)):
                api.list_models("http://modelstub:9088/v1", False, "token")
            pool.return_value.urlopen.assert_called_once()


class CatalogAdmin(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = get_user_model().objects.create_user("operator", is_superuser=True, is_staff=True)

    def setUp(self):
        self.client.force_login(self.admin)
        self.data = {"provider": "openai", "api_key": "fixture-secret-a"}
        self.path = "/models/discover/"
        self.fetch = self.enterContext(
            patch("ops.models_api.list_models", return_value=["alpha", "beta"], create=True)
        )
        self.ask = self.enterContext(patch("ops.models_api.ask"))
        self.dns = self.enterContext(patch("ops.models_api.resolved", side_effect=AssertionError("network")))

    def tearDown(self):
        self.ask.assert_not_called()
        self.dns.assert_not_called()

    def save(self, **overrides):
        data = self.data | dict(role="sre", model="alpha", active="on") | overrides
        self.assertEqual(self.client.post("/models/new/", data).status_code, 302)
        return Profile.objects.get(role=data["role"])

    def test_discovery_post_only_csrf_protected_admin_only(self):
        self.assertEqual(Client().post(self.path, self.data).status_code, 302)
        regular = Client()
        regular.force_login(get_user_model().objects.create_user("regular"))
        self.assertEqual(regular.post(self.path, self.data).status_code, 302)
        self.assertEqual(self.client.get(self.path).status_code, 405)
        protected = Client(enforce_csrf_checks=True)
        protected.force_login(self.admin)
        self.assertEqual(protected.post(self.path, self.data).status_code, 403)
        self.fetch.assert_not_called()

    def test_http_network_warning_excludes_loopback_and_tls(self):
        text = "当前网页使用 HTTP"
        self.assertContains(self.client.get("/models/new/"), text)
        self.assertNotContains(self.client.get("/models/new/", secure=True), text)
        for host in ("127.0.0.1:8080", "localhost", "[::1]"):
            self.assertNotContains(self.client.get("/models/new/", HTTP_HOST=host), text)

    def test_timeout_and_old_profile_preserve_original_settings(self):
        profile = self.save(provider="custom", endpoint="https://api.openai.com/v1")
        edit = self.client.get(f"/models/{profile.pk}/edit/")
        self.assertEqual(edit.context["form"]["provider"].value(), "custom")
        self.assertFalse(profile.completion_limit)
        self.fetch.side_effect = TimeoutError()
        response = self.client.post(
            f"/models/{profile.pk}/discover/",
            dict(provider="custom", endpoint=profile.endpoint, revision=profile.revision),
        )
        self.assertEqual(response.status_code, 502)
        self.assertTrue(Audit.objects.filter(action="model_list", code="timeout").exists())
        self.assertNotIn(self.data["api_key"], str(response.json()))

    def test_saving_preset_rejects_conflicting_destination_and_duplicate_fields(self):
        data = self.data | dict(role="sre", model="alpha", active="on")
        for override in (
            dict(provider=["deepseek", "openai"]),
            dict(endpoint="https://another.example/v1"),
            dict(internal="on"),
        ):
            with self.subTest(override=override):
                response = self.client.post("/models/new/", data | override)
                self.assertEqual(response.status_code, 200)
                self.assertNotContains(response, self.data["api_key"])
        self.assertFalse(Profile.objects.exists())
        self.fetch.assert_not_called()

    def test_form_defaults_and_selection_without_typing_ids(self):
        page = self.client.get("/models/new/?role=review")
        for value in (
            "OpenAI",
            "DeepSeek",
            "硅基流动",
            "Groq",
            "OpenRouter",
            "Mistral",
            "获取模型列表",
            "自定义",
        ):
            self.assertContains(page, value)
        self.assertEqual(page.context["form"]["role"].value(), "review")
        self.assertEqual(page.context["form"]["provider"].value(), "openai")
        self.assertEqual(page.context["form"]["endpoint"].value(), "https://api.openai.com/v1")
        profile = self.save()
        self.assertEqual(profile.model, profile.expected)
        self.assertEqual(profile.endpoint, "https://api.openai.com/v1")
        self.assertTrue(profile.completion_limit)
        self.assertTrue(profile.name)
        self.assertIn("alpha", profile.name)
        self.assertEqual(profile.existing_token(), self.data["api_key"])
        self.assertNotIn(self.data["api_key"], profile.token)
        self.assertNotContains(self.client.get(f"/models/{profile.pk}/edit/"), self.data["api_key"])
        self.fetch.assert_not_called()

    def test_no_save_or_chats_during_listing_and_no_secret_in_audit(self):
        for provider, url in (
            ("openai", "https://api.openai.com/v1"),
            ("deepseek", "https://api.deepseek.com"),
            ("siliconflow", "https://api.siliconflow.cn/v1"),
            ("openrouter", "https://openrouter.ai/api/v1"),
            ("groq", "https://api.groq.com/openai/v1"),
            ("mistral", "https://api.mistral.ai/v1"),
        ):
            with self.subTest(provider=provider):
                self.fetch.reset_mock()
                response = self.client.post(self.path, self.data | dict(provider=provider))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json(), {"models": ["alpha", "beta"]})
                self.assertIn("no-store", response["Cache-Control"])
                self.fetch.assert_called_once_with(url, False, self.data["api_key"])
        self.assertFalse(Profile.objects.exists())
        self.assertEqual(Audit.objects.filter(action="model_list", result="ok").count(), 6)
        self.assertNotIn(self.data["api_key"], str(list(Audit.objects.values())))

    def test_presets_cannot_be_repointed_or_leak_stored_keys(self):
        profile = self.save()
        original = profile.revision
        path = f"/models/{profile.pk}/discover/"
        data = dict(provider="openai", revision=original)
        for params in (
            data | {"provider": "deepseek"},
            data | {"internal": "on"},
            data | {"provider": "custom", "endpoint": "https://other.example/v1"},
            data | {"endpoint": "https://other.example/v1", "api_key": "fresh"},
            data | {"revision": "wrong"},
            data | {"provider": "unknown", "api_key": "fresh"},
            data | {"provider": ["openai", "deepseek"]},
            data | {"extra": "field"},
        ):
            with self.subTest(params=params):
                self.assertEqual(self.client.post(path, params).status_code, 400)
        self.fetch.assert_not_called()
        self.assertEqual(self.client.post(path, data).status_code, 200)
        self.fetch.assert_called_once_with(profile.endpoint, False, self.data["api_key"])
        self.fetch.reset_mock()
        self.assertEqual(self.client.post(path, data | dict(api_key="new-only")).status_code, 200)
        self.fetch.assert_called_once_with(profile.endpoint, False, "new-only")
        profile.refresh_from_db()
        self.assertEqual(profile.existing_token(), self.data["api_key"])
        self.assertEqual(profile.revision, original)

    def test_form_rejects_missing_or_invalid_credentials_and_address(self):
        for params in (
            {"provider": "openai"},
            self.data | {"api_key": "bad\nkey"},
            self.data | {"provider": "unknown"},
            self.data | dict(endpoint="https://other.example"),
            self.data | dict(provider="custom", endpoint="http://169.254.169.254/v1", internal="on"),
            self.data | dict(provider="custom", endpoint="http://private.example/v1"),
        ):
            response = self.client.post(self.path, params)
            self.assertEqual(response.status_code, 400)
            self.assertNotIn(self.data["api_key"], str(response.json()))
        self.fetch.assert_not_called()
        self.assertEqual(
            self.client.post(
                self.path, dict(provider="custom", endpoint="http://modelstub/v1", internal="on")
            ).status_code,
            200,
        )
        self.fetch.assert_called_once_with("http://modelstub/v1", True, "")

    def test_error_is_static_and_manual_configuration_still_works(self):
        self.fetch.side_effect = Blocked("model_key")
        response = self.client.post(self.path, self.data)
        self.assertEqual(response.status_code, 502)
        self.assertIn("API Key", response.json()["error"])
        self.assertNotIn(self.data["api_key"], response.json()["error"])
        self.assertTrue(Audit.objects.filter(action="model_list", result="failed", code="model_key").exists())
        self.save(expected="alpha-snapshot")
        conflict = self.client.post(
            "/models/new/", self.data | dict(role="review", model="alpha-snapshot", active="on")
        )
        self.assertContains(conflict, "模型身份必须不同")
        self.assertNotContains(conflict, self.data["api_key"])
        self.assertEqual(Profile.objects.count(), 1)
        self.fetch.assert_called_once()
