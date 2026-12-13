"""Candidate selection only. No credentials or approval authority."""

import re


def choices(cfg, planner, reviewer=None):
    def valid(x):
        return isinstance(x, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,95}", x)

    if not valid(planner):
        return []
    result = []
    for i, row in enumerate([cfg["model"], *cfg.get("fallback_providers", [])]):
        provider = row.get("provider")
        model = row.get("model" if i else "default") if reviewer is None else reviewer
        if provider not in ("openai-api", "openai-codex") or row.get("base_url"):
            continue
        if valid(model) and model != planner and (provider, model) not in result:
            result.append((provider, model))
    return result
