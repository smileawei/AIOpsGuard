from cryptography.exceptions import UnsupportedAlgorithm
from django import forms

import guard
import remote
from ops import models_api as api
from ops import runtime as rt
from ops import sshkeys

from . import enrollment
from .jobs import pair_valid
from .models import Host, Preferences, Profile


class ConnectionForm(forms.ModelForm):
    port = forms.IntegerField(label="SSH 端口", min_value=1, max_value=65535, initial=22)
    key_name = forms.ChoiceField(label="SSH 登录密钥", required=False)

    class Meta:
        model = Host
        fields = ["address", "port", "username", "key_name"]
        labels = {"address": "IP 地址或主机名"}
        widgets = {
            "address": forms.TextInput(attrs={"placeholder": "例如 192.0.2.11"}),
            "username": forms.TextInput(attrs={"placeholder": "monitor"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.keys = rt.fresh("execbus/status.json").get("keys", [])
        self.fields["key_name"].choices = [("", "新建专用密钥（推荐）")] + [
            (s, enrollment.key_title(s)) for s in self.keys
        ]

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

    def clean(self):
        data = super().clean()
        if hasattr(self.data, "getlist") and (
            set(self.data) - set(self.fields) - {"csrfmiddlewaretoken"}
            or any(len(self.data.getlist(k)) != 1 for k in self.data)
        ):
            raise forms.ValidationError("请求字段不正确，请刷新页面后重试。")
        return data


class HostPublicInput(forms.Textarea):
    """Prevent accidentally pasted private keys from being echoed on a form error."""

    def value_from_datadict(self, data, files, name):
        raw = super().value_from_datadict(data, files, name)
        return "" if raw and "PRIVATE KEY" in raw.upper() else raw


class HostIdentityForm(ConnectionForm):
    class Meta(ConnectionForm.Meta):
        fields = [*ConnectionForm.Meta.fields, "host_key"]
        widgets = {
            **ConnectionForm.Meta.widgets,
            "host_key": HostPublicInput(
                attrs={
                    "rows": 3,
                    "placeholder": "粘贴命令返回的整行 ssh-ed25519 … SHA256:…",
                    "spellcheck": "false",
                }
            ),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["key_name"].required = True
        self.fields["key_name"].error_messages["required"] = "请先生成安装命令或选择已有密钥。"
        self.fields["host_key"].error_messages["required"] = "请粘贴目标服务器的主机公钥，不能填写私钥。"

    def clean_host_key(self):
        value = self.cleaned_data["host_key"]
        try:
            pair, fingerprint = remote.public_key(value)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise forms.ValidationError("请粘贴完整的 SSH 主机公钥，不要使用私钥或单独的指纹。") from None
        if any(part.startswith("SHA256:") and part != fingerprint for part in value.split()[2:]):
            raise forms.ValidationError("粘贴的指纹与主机公钥不符，请重新核对。")
        name = self.cleaned_data.get("key_name", "")
        if name.startswith("og:") and name.endswith("-" + sshkeys.public_id(pair)):
            raise forms.ValidationError("这是 OpsGuard 登录公钥，请粘贴目标服务器返回的主机公钥。")
        self.instance.fingerprint = fingerprint
        return pair


class HostForm(HostIdentityForm):
    confirmation = forms.CharField(max_length=256, required=False, widget=forms.HiddenInput)
    confirmed = forms.BooleanField(
        label="我已通过可信渠道核对目标主机的指纹", error_messages={"required": "请核对指纹后确认。"}
    )

    class Meta(HostIdentityForm.Meta):
        fields = ["alias", *HostIdentityForm.Meta.fields, "enabled"]
        widgets = {
            **HostIdentityForm.Meta.widgets,
            "alias": forms.TextInput(attrs={"placeholder": "可选，留空按地址生成"}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["alias"].required = False

    def clean_alias(self):
        if not self.cleaned_data["alias"]:
            return ""
        try:
            name = guard.alias(self.cleaned_data["alias"])
            if name == guard.LOCAL:
                raise ValueError()
            return name
        except ValueError:
            raise forms.ValidationError(
                "别名需以字母或数字开头，仅允许字母、数字、下划线和短横线。local 为保留名。"
            ) from None

    def clean_confirmed(self):
        if self.data.get("confirmed") != "on":
            raise forms.ValidationError("请核对指纹后确认。")
        return True

    def clean(self):
        data = super().clean()
        if not data.get("alias") and "alias" not in self.errors and data.get("address"):
            data["alias"] = enrollment.alias_for(data["address"])
        if not self.errors and not enrollment.matches(data):
            self.add_error("confirmed", "主机信息已变更或确认已过期，请重新核对指纹。")
        return data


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
