import unittest


class Routes(unittest.TestCase):
    def test_cross(self):
        from routes import choices

        cfg = {
            "model": {"provider": "openai-api", "default": "m1"},
            "fallback_providers": [{"provider": "openai-codex", "model": "m1"}],
        }
        self.assertEqual(choices(cfg, "m2"), [("openai-api", "m1"), ("openai-codex", "m1")])
        self.assertEqual(choices(cfg, "m1"), [])
        self.assertEqual(choices(cfg, "m1", "m2"), [("openai-api", "m2"), ("openai-codex", "m2")])
        self.assertEqual(choices(cfg, None), [])
        cfg["fallback_providers"][0]["model"] = "m2"
        self.assertEqual(choices(cfg, "m2"), [("openai-api", "m1")])
