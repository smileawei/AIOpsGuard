from django.utils import timezone

from ops import runtime as rt

VERSION = (rt.BASE / "VERSION").read_text().strip()

NAV = [
    ("home", "工作台", "grid"),
    ("diagnose", "AI 诊断", "pulse"),
    ("history", "诊断历史", "history"),
    ("hosts", "主机管理", "server"),
    ("models", "模型管理", "boxes"),
    ("audit", "审计日志", "file"),
    ("settings", "系统设置", "settings"),
]


def services():
    return [
        ("Web 管理后台", True),
        ("SRE 调度器", bool(rt.fresh("activity/status.json", 60))),
        ("独立审核服务", bool(rt.fresh("reviewbus/status.json"))),
        ("SSH 执行器", bool(rt.fresh("execbus/status.json"))),
    ]


def shell(request):
    if not request.user.is_authenticated:
        return {}
    state = services()
    return dict(
        navigation=NAV,
        services=state,
        ready=all(s[1] for s in state),
        today=timezone.localdate(),
        version=VERSION,
    )
