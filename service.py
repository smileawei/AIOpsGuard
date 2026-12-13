"""Shared review protocol and structured metric schema."""

import json
import math

from guard import LOCAL, POLICY, alias, validate

FIELDS = {
    "health": ("load1", "uptime_s", "cores"),
    "cpu": ("used_pct", "system_pct", "iowait_pct"),
    "memory": ("MemTotal", "MemAvailable", "SwapFree", "SwapTotal"),
    "disk": ("total_bytes", "free_bytes", "inodes", "free_inodes"),
    "io": ("read_bytes", "write_bytes", "pressure_avg10"),
    "oom": ("oom_kill", "delta"),
    "services": ("system", "failed", "nginx", "docker", "sshd"),
}
SYSTEM_STATES = (
    "initializing",
    "starting",
    "running",
    "degraded",
    "maintenance",
    "stopping",
    "offline",
    "unknown",
)
UNIT_STATES = (
    "active",
    "reloading",
    "inactive",
    "failed",
    "activating",
    "deactivating",
    "maintenance",
    "refreshing",
    "unavailable",
)
REVIEW_RULES = (
    "Independent security reviewer. Reply exactly ALLOW or DENY. "
    "Approve only relevant fixed read-only Linux probes (numeric metrics or enumerated service states). "
    "The separate check:list action lists aliases only, without addresses or credentials. "
    "No commands, arguments or changes. Permitted incident:action combinations: "
    + ", ".join(f"{kind}:{action}" for kind, actions in POLICY.items() for action in actions)
    + ". Otherwise DENY."
)


def payload(req, model):
    req = validate(req)
    return dict(
        model=model,
        max_tokens=256,
        messages=[
            dict(role="system", content=REVIEW_RULES),
            dict(role="user", content=req["incident"] + ":" + req["action"]),
        ],
    )


def content(response):
    if type(response.get("choices")) is not list or len(response["choices"]) != 1:
        raise ValueError("choices")
    (choice,) = response["choices"]
    msg = choice["message"]
    if (
        choice.get("finish_reason") != "stop"
        or msg.get("refusal")
        or msg.get("tool_calls")
        or msg.get("function_call")
        or type(msg.get("content")) is not str
    ):
        raise ValueError("refusal")
    return msg["content"]


def verdict(response):
    try:
        if content(response) == "ALLOW":
            return b"ALLOW"
    except (KeyError, ValueError, TypeError, AttributeError):
        pass
    return b"DENY"


def check_request(req, send):
    try:
        data = json.dumps(validate(req), sort_keys=True).encode("ascii")
    except ValueError as exc:
        raise PermissionError() from exc
    return b"ALLOW" if send(data, "channel") == b"ALLOW" else b"DENY"


def checked(action, metrics):
    if type(metrics) is not dict:
        raise ValueError("shape")
    if action == "list":
        names = metrics.get("aliases")
        if (
            set(metrics) != {"aliases"}
            or type(names) is not list
            or len(names) > 32
            or any(alias(n) != n or n == LOCAL for n in names)
            or sorted(set(names)) != names
        ):
            raise ValueError("inventory")
    else:
        if action not in FIELDS or set(metrics) != set(FIELDS[action]):
            raise ValueError("fields")
        for key, x in metrics.items():
            if action == "services" and key != "failed":
                if x not in (SYSTEM_STATES if key == "system" else UNIT_STATES):
                    raise ValueError("state")
                continue
            if type(x) not in (float, int) or not 0 <= x < 1e24 or not math.isfinite(x):
                raise ValueError("number")
            if key.endswith("_pct") or key == "pressure_avg10":
                if x > 100:
                    raise ValueError("percent")
            elif key != "load1" and type(x) is not int:
                raise ValueError("integer")
        for small, big in [
            ("MemAvailable", "MemTotal"),
            ("SwapFree", "SwapTotal"),
            ("free_bytes", "total_bytes"),
            ("free_inodes", "inodes"),
            ("delta", "oom_kill"),
        ]:
            if small in metrics and metrics[small] > metrics[big]:
                raise ValueError("range")
        for positive in ("cores", "total_bytes", "MemTotal"):
            if metrics.get(positive) == 0:
                raise ValueError("zero")
    return json.dumps(metrics, allow_nan=False).encode()
