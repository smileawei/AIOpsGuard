import unittest
from types import SimpleNamespace as NS

from channel import decide


class Channel(unittest.TestCase):
    def test_policy(self):
        from service import check_request

        r = dict(target="local", incident="slow", action="disk")
        with self.assertRaises(PermissionError):
            check_request(r, lambda *_: b"ALLOW")
        for result in [b"ALLOW", b"ALLOW ", b"DENY", b""]:
            self.assertEqual(
                check_request(r | dict(incident="check"), lambda *_: result) == b"ALLOW", result == b"ALLOW"
            )

    def test_binding(self):
        cfg = {
            "model": {"provider": "openai-api", "default": "m1"},
            "fallback_providers": [{"provider": "openai-codex", "model": "m1"}],
        }
        r = dict(target="local", incident="check", action="health")
        calls = []

        def ask(**kw):
            calls.append(kw["provider"])
            kw["route_info"].update(provider=kw["provider"], model="m1")
            self.assertEqual(kw["messages"][-1]["content"], "check:health")
            return NS(model=reported, choices=[NS(finish_reason="stop", message=NS(content=text))])

        for answer, result in [
            (("m1", "ALLOW"), True),
            (("m2", "ALLOW"), False),
            (("m1", "DENY"), False),
            (("m1", "ALLOW extra"), False),
        ]:
            reported, text = answer
            calls.clear()
            self.assertEqual(decide(cfg, "m2", r, ask), result)
            self.assertEqual(calls, ["openai-api"])
        self.assertFalse(decide(cfg, "m1", r, ask))
        calls.clear()
        reported = "m1"
        text = "ALLOW"

        def fail(**kw):
            if kw["provider"] == "openai-api":
                raise ConnectionError()
            return ask(**kw)

        self.assertTrue(decide(cfg, "m2", r, fail))
        self.assertEqual(calls, ["openai-codex"])
