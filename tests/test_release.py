from pathlib import Path
from unittest import TestCase

import yaml

from scripts import release


class Release(TestCase):
    def test_packaged_version_matches_default_compose_image(self):
        root = Path(__file__).resolve().parents[1]
        version = (root / "VERSION").read_text().strip()
        self.assertIn("opsguard-local:" + version + "}", (root / "compose.yaml").read_text())
        self.assertIn("!VERSION", (root / ".dockerignore").read_text())
        self.assertIn("VERSION", (root / "Dockerfile").read_text())

    def test_workflow_parses_before_push(self):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/checks.yml"
        workflow = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        self.assertIn("push", workflow["on"])
        self.assertIn("pull_request", workflow["on"])
        for step in workflow["jobs"]["checks"]["steps"]:
            self.assertIsInstance(step.get("run", step.get("uses")), str)

    def test_private_files(self):
        for path in [
            "runtime/db/control.sqlite3",
            "./.env",
            "compose.override.yaml",
            "compose.override.yml",
            "docker-compose.override.yaml",
            "docker-compose.override.yml",
            "deploy/sample.service",
            "local.pem",
            "old/secrets/history",
            "cache/a.pyc",
            ".legacy-local/README.md",
        ]:
            self.assertTrue(release.problem(path, b""), path)
        for value in [
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            "https://example.org/?token=" + "A" * 30,
            "postgresql://a:" + "not-real@db.example/db",
            "/home/" + "demo/ops",
            "id" + "@gmail.com",
        ]:
            self.assertTrue(release.problem("README.md", value.encode()), value)
        self.assertFalse(release.problem(".env.example", b"OPSGUARD_PORT=8080"))
        self.assertFalse(release.problem("tests/fixtures/provider.py", b"fake data"))

    def test_hash_is_not_a_host_fingerprint(self):
        self.assertFalse(release.problem("Dockerfile", b"FROM python@sha256:" + b"f" * 64))
        self.assertEqual(
            release.problem("notes.md", b"Key SHA256:" + b"z" * 43 + b"\n"), "deployment fingerprint"
        )
