from cryptography.exceptions import UnsupportedAlgorithm
from django import forms

import guard
import remote
from ops import models_api as api
from ops import runtime as rt

from .jobs import pair_valid
from .models import Host, Preferences, Profile


class HostForm(forms.ModelForm):
    port = forms.IntegerField(label="SSH 端口", min_value=1, max_value=65535, initial=22)
    key_name = forms.ChoiceField(
        label="预置 SSH 密钥", help_text="只列出执行器可读的密钥名称，私钥始终留在执行端。"
    )

    class Meta:
        model = Host
        fields = ["alias", "address", "port", "username", "key_name", "host_key", "enabled"]
        widgets = {
            "alias": forms.TextInput(attrs={"placeholder": "例如 edge-01"}),
            "address": forms.TextInput(attrs={"placeholder": "主机名、IPv4 或 IPv6"}),
            "username": forms.TextInput(attrs={"placeholder": "monitor"}),
            "host_key": forms.Textarea(attrs={"rows": 3, "placeholder": "ssh-ed25519 AAAA…"}),
        }
        help_texts = {"host_key": "从可信管理渠道获得主机公钥，填写密钥类型和完整 Base64 内容。"}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.keys = rt.fresh("execbus/status.json").get("keys", [])
        self.fields["key_name"].choices = [("", "请选择密钥" if self.keys else "执行端暂无可用密钥")] + [
            (s, s) for s in self.keys
        ]

    def clean_alias(self):
        try:
            name = guard.alias(self.cleaned_data["alias"])
            if name == guard.LOCAL:
                raise ValueError()
            return name
        except ValueError:
            raise forms.ValidationError(
                "别名需以字母或数字开头，仅允许字母、数字、下划线和短横线。local 为保留名。"
            ) from None

    def clean_address(self):
        try:
            return remote.destination(self.cleaned_data["address"])
        except ValueError:
            raise forms.ValidationError("请输入有效的非环回主机名或 IP 地址。") from None

    def clean_username(self):
        value = self.cleaned_data["username"]
        if not remote.USER.fullmatch(value):
            raise forms.ValidationError("SSH 用户名不符合要求。")
        return value

    def clean_host_key(self):
        try:
            pair, fingerprint = remote.public_key(self.cleaned_data["host_key"])
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise forms.ValidationError(
                "公钥格式不正确，请核对 SSH 主机公钥，不能使用私钥或指纹代替。"
            ) from None
        self.instance.fingerprint = fingerprint
        return pair


# Public presets are also the source of the endpoint shown in the browser.
PROVIDERS = {
    "openai": {"label": "OpenAI", "endpoint": "https://api.openai.com/v1", "completion_limit": True},
    "deepseek": {"label": "DeepSeek", "endpoint": "https://api.deepseek.com"},
    "siliconflow": {"label": "硅基流动", "endpoint": "https://api.siliconflow.cn/v1"},
    "openrouter": {"label": "OpenRouter", "endpoint": "https://openrouter.ai/api/v1"},
    "groq": {"label": "Groq", "endpoint": "https://api.groq.com/openai/v1"},
    "mistral": {"label": "Mistral", "endpoint": "https://api.mistral.ai/v1"},
}


def provider_for(profile):
    for key, preset in PROVIDERS.items():
        if (
            not profile.internal
            and profile.endpoint == preset["endpoint"]
            and profile.completion_limit == preset.get("completion_limit", False)
        ):
            return key
    return "custom"


class ModelAccessForm(forms.ModelForm):
    """Use identical destination and credential rules for listing and saving."""

    provider = forms.ChoiceField(
        label="模型供应商",
        choices=[(code, p["label"]) for code, p in PROVIDERS.items()] + [("custom", "自定义兼容接口")],
        required=False,
    )
    api_key = forms.CharField(
        label="API Key",
        max_length=4096,
        required=False,
        widget=forms.PasswordInput(
            attrs={"autocomplete": "new-password", "placeholder": "输入供应商的 API Key"}
        ),
    )

    class Meta:
        model = Profile
        fields = ["provider", "endpoint", "internal", "api_key"]
        widgets = {"endpoint": forms.TextInput(attrs={"placeholder": "https://api.example.com/v1"})}
        help_texts = {
            "endpoint": "请填写基础路径。系统会追加 /models 或 /chat/completions。",
            "internal": "仅允许私网地址。HTTP 会明文传输请求，请仅在可信内网使用。",
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["endpoint"].required = False
        if self.instance._state.adding:
            self.initial["provider"] = "openai"
            self.initial["endpoint"] = PROVIDERS["openai"]["endpoint"]
        else:
            self.initial["provider"] = provider_for(self.instance)
            self.fields["api_key"].widget.attrs["placeholder"] = "留空使用此配置已保存的密钥"
            self.fields["api_key"].help_text = "更换地址时请重新填写。已保存的密钥不会显示在浏览器中。"

    def clean(self):
        data = super().clean()
        if hasattr(self.data, "getlist") and any(len(self.data.getlist(k)) > 1 for k in self.fields):
            raise forms.ValidationError("表单字段重复，请刷新页面后重试。")
        if self.errors:
            return data
        provider = data.get("provider") or "custom"
        preset = PROVIDERS.get(provider)
        address = data.get("endpoint", "").rstrip("/")
        internal = data.get("internal", False)
        if preset:
            if internal or (address and address != preset["endpoint"]):
                self.add_error("provider", "地址或网络类型与供应商不匹配，请重新选择或改用自定义接口。")
                return data
            address = preset["endpoint"]
        try:
            data["endpoint"] = api.endpoint(address, internal)
        except ValueError:
            self.add_error("endpoint", "地址不合法或与网络类型不匹配。公网接口仅支持 HTTPS。")
            return data
        key = data.get("api_key", "")
        if key and (not key.isascii() or not key.isprintable() or " " in key):
            self.add_error("api_key", "密钥格式不正确。")
        if not key:
            # Never transfer a stored secret to a new URL or a new network scope.
            if (
                not self.instance._state.adding
                and self.instance.endpoint == data["endpoint"]
                and self.instance.internal == internal
            ):
                try:
                    data["api_key"] = self.instance.existing_token()
                except rt.Blocked:
                    self.add_error("api_key", "无法读取已保存的密钥，请核对密钥挂载。")
            elif not internal:
                self.add_error("api_key", "请填写此地址对应的 API Key。")
        return data


class ProfileForm(ModelAccessForm):
    class Meta(ModelAccessForm.Meta):
        fields = [
            "name",
            "role",
            "provider",
            "endpoint",
            "internal",
            "model",
            "expected",
            "completion_limit",
            "api_key",
            "active",
        ]
        help_texts = {
            **ModelAccessForm.Meta.help_texts,
            "expected": "留空严格匹配所选 ID。若使用别名，请填写响应中的真实 model 字段。",
            "completion_limit": "默认发送 max_tokens。按接口要求选择，系统不会自动切换并重试。",
            "active": "每个职责只能启用一套配置，启用后原配置自动停用。",
        }
        widgets = {
            **ModelAccessForm.Meta.widgets,
            "name": forms.TextInput(attrs={"placeholder": "自动生成，也可自行填写"}),
            "model": forms.TextInput(
                attrs={
                    "placeholder": "从列表选择，或手动输入模型 ID",
                    "autocomplete": "off",
                    "spellcheck": "false",
                }
            ),
            "expected": forms.TextInput(attrs={"placeholder": "与请求模型 ID 相同"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["name"].required = False
        if not self.instance._state.adding:
            self.fields["role"].disabled = True

    def clean(self):
        data = super().clean()
        role = data.get("role")
        if not role:
            return data
        preset = PROVIDERS.get(data.get("provider"))
        if preset:
            data["completion_limit"] = preset.get("completion_limit", False)
        if not data.get("name") and "name" not in self.errors and data.get("model"):
            label = preset["label"] if preset else dict(Profile.ROLES)[role]
            base = f"{label} · {data['model']}"[:64]
            data["name"] = base
            if Profile.objects.exclude(pk=self.instance.pk).filter(name=base).exists():
                data["name"] = f"{base[:55]} · {self.instance.pk[:6]}"
        data["expected"] = data.get("expected") or data.get("model", "")
        for field in ("model", "expected"):
            if not api.ID.fullmatch(data.get(field, "")):
                self.add_error(field, "模型 ID 含有不支持的字符。")
        if data.get("active") and all(k in data for k in ("model", "expected")):
            other = Profile.objects.exclude(role=role).filter(active=True).first()
            if other and not pair_valid(Profile(model=data["model"], expected=data["expected"]), other):
                self.add_error("expected", "SRE 与审核的模型身份必须不同，包含请求名称和预期返回 ID。")
        return data

    def _get_validation_exclusions(self):
        # Uniqueness for the active slot is enforced after the transactional swap.
        return super()._get_validation_exclusions() | {"active"}


class PreferencesForm(forms.ModelForm):
    retention = forms.IntegerField(
        label="对话保留天数", min_value=1, max_value=3650, help_text="自最后活动起计算，按小时清理。"
    )
    steps = forms.IntegerField(label="每轮最多采集次数", min_value=1, max_value=16)
    seconds = forms.IntegerField(label="每轮超时（秒）", min_value=15, max_value=600)

    class Meta:
        model = Preferences
        fields = ["retention", "steps", "seconds"]


class Question(forms.Form):
    def clean(self):
        data = super().clean()
        if set(self.data) - set(self.fields) - {"csrfmiddlewaretoken"} or any(
            len(self.data.getlist(k)) != 1 for k in self.fields if hasattr(self.data, "getlist")
        ):
            raise forms.ValidationError("诊断请求只能包含固定表单字段。")
        return data

    question = forms.CharField(
        label="故障描述",
        max_length=3000,
        widget=forms.Textarea(
            attrs={"rows": 5, "placeholder": "例如，应用响应突然变慢，请检查 CPU、内存和 IO 是否存在瓶颈。"}
        ),
    )


class NewDiagnosis(Question):
    host = forms.ModelChoiceField(
        label="目标主机",
        queryset=Host.objects.filter(enabled=True).order_by("alias"),
        empty_label="选择一台已启用的主机",
    )
    field_order = ["host", "question"]
