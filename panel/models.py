from uuid import uuid4

from django.db import models
from django.utils import timezone

from ops import runtime as rt


def uid():
    return uuid4().hex


class Identified(models.Model):
    id = models.CharField(primary_key=True, max_length=32, default=uid, editable=False)
    created = models.DateTimeField(default=timezone.now, editable=False, db_index=True)

    class Meta:
        abstract = True


class Host(Identified):
    revision = models.CharField(max_length=32, default=uid, editable=False)
    alias = models.CharField("主机别名", max_length=48, unique=True)
    address = models.CharField("地址", max_length=253)
    port = models.PositiveIntegerField("SSH 端口", default=22)
    username = models.CharField("SSH 用户名", max_length=32)
    host_key = models.CharField("可信主机公钥", max_length=4096)
    fingerprint = models.CharField(max_length=100, editable=False)
    key_name = models.CharField("执行端 SSH 密钥", max_length=64)
    enabled = models.BooleanField("启用主机", default=True)

    def target(self):
        return {
            k: getattr(self, k)
            for k in ("revision", "alias", "address", "port", "username", "host_key", "key_name")
        }

    def __str__(self):
        return self.alias


class Profile(Identified):
    ROLES = [("sre", "SRE 分析"), ("review", "独立审核")]
    role = models.CharField("模型职责", max_length=8, choices=ROLES)
    name = models.CharField("配置名称", max_length=64, unique=True)
    revision = models.CharField(max_length=32, default=uid, editable=False)
    endpoint = models.CharField("API 基础地址", max_length=512)
    internal = models.BooleanField("允许指定的内网或宿主机服务", default=False)
    model = models.CharField("请求模型 ID", max_length=160)
    expected = models.CharField("预期返回模型 ID", max_length=160, blank=True)
    completion_limit = models.BooleanField("使用 max_completion_tokens 限制输出", default=False)
    token = models.TextField(editable=False)
    active = models.BooleanField("设为当前使用的模型", default=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["role"], condition=models.Q(active=True), name="one_profile_per_role"
            )
        ]

    def config(self):
        return {
            k: getattr(self, k)
            for k in (
                "id",
                "revision",
                "role",
                "endpoint",
                "internal",
                "model",
                "expected",
                "completion_limit",
                "token",
            )
        }

    def set_token(self, key):
        self.revision = uid()
        self.token = rt.seal(self.role, key, f"profile:{self.pk}:{self.revision}")

    def existing_token(self):
        return rt.open_seal(self.role, self.token, f"profile:{self.pk}:{self.revision}")


class Preferences(models.Model):
    retention = models.PositiveIntegerField("对话保留天数", default=30)
    steps = models.PositiveIntegerField("每轮采集上限", default=8)
    seconds = models.PositiveIntegerField("每轮最长秒数", default=180)

    @classmethod
    def load(cls):
        return cls.objects.get_or_create(pk=1)[0]


class Conversation(Identified):
    host = models.ForeignKey(Host, null=True, on_delete=models.SET_NULL, related_name="sessions")
    alias = models.CharField(max_length=48)
    host_revision = models.CharField(max_length=32)
    updated = models.DateTimeField(default=timezone.now, db_index=True)
    mode = models.CharField(max_length=12, default="diagnose")

    @property
    def can_reply(self):
        return self.mode == "diagnose" and bool(
            self.host_id and self.host.enabled and self.host.revision == self.host_revision
        )


OPEN = ("queued", "running")
STATES = [
    ("queued", "排队中"),
    ("running", "诊断中"),
    ("done", "已完成"),
    ("denied", "审核拒绝"),
    ("failed", "未完成"),
    ("cancelled", "已取消"),
]


class Run(Identified):
    conversation = models.ForeignKey(Conversation, on_delete=models.CASCADE, related_name="runs")
    status = models.CharField(max_length=12, choices=STATES, default="queued", db_index=True)
    permit = models.JSONField()
    question = models.TextField()
    code = models.CharField(max_length=40, blank=True)
    finished = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["conversation"], condition=models.Q(status__in=OPEN), name="one_open_per_conversation"
            )
        ]

    @property
    def prompt(self):
        return rt.open_seal("history", self.question, "question:" + self.pk)

    @property
    def busy(self):
        return self.status in OPEN


class Event(Identified):
    run = models.ForeignKey(Run, on_delete=models.CASCADE, related_name="events")
    kind = models.CharField(max_length=20)
    data = models.TextField()

    class Meta:
        ordering = ["created", "id"]

    @property
    def payload(self):
        from guard import unique_json

        return unique_json(rt.open_seal("history", self.data, f"event:{self.run_id}:{self.pk}:{self.kind}"))


class Audit(models.Model):
    created = models.DateTimeField(default=timezone.now, db_index=True)
    run = models.CharField(max_length=32, blank=True, db_index=True)
    alias = models.CharField(max_length=48, blank=True, db_index=True)
    action = models.CharField(max_length=40)
    result = models.CharField(max_length=20, default="ok")
    code = models.CharField(max_length=40, blank=True)


class LoginAttempt(models.Model):
    address = models.CharField(max_length=64, primary_key=True)
    count = models.PositiveIntegerField(default=0)
    start = models.DateTimeField(default=timezone.now)
