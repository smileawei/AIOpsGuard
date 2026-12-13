"""Offline compatibility adapter. No session database or automatic identity discovery."""

from routes import choices
from service import payload, verdict


def decide(cfg, planner, r, ask, override=None):
    for provider, model in choices(cfg, planner, override):
        info = {}
        try:
            answer = ask(
                provider=provider,
                model=model,
                messages=payload(r, model)["messages"],
                timeout=7,
                max_tokens=256,
                route_info=info,
            )
        except Exception as exc:
            status = getattr(exc, "status_code", None)
            if (
                status in (429, 500, 502, 503, 504)
                or isinstance(exc, ConnectionError)
                or type(exc).__name__ == "APIConnectionError"
            ):
                continue
            raise
        if info.get("provider") != provider or info.get("model") != model or answer.model != model:
            return False
        choices_data = [
            {"finish_reason": c.finish_reason, "message": vars(c.message)} for c in answer.choices
        ]
        return verdict({"choices": choices_data}) == b"ALLOW"
    return False
