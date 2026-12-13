"""Authenticated enrollment pages. Only local key metadata crosses the control socket."""

from cryptography.exceptions import UnsupportedAlgorithm
from django.http import JsonResponse
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST

import remote
from ops import runtime as rt
from ops import sshkeys, transport

from . import enrollment, forms, jobs
from .models import Host
from .text import error
from .views import admin, page


def _invalid(message="请检查输入内容。"):
    return JsonResponse({"error": message}, status=400)


def _unavailable(exc):
    return JsonResponse({"error": error(exc.code)}, status=503)


def _lookup(*, name="", label="opsguard"):
    operation = "key_public" if name else "key_create"
    data = {"action": "public", "name": name} if name else {"action": "create", "label": label}
    try:
        result = transport.call("keys", data, timeout=14)
        if type(result) is not dict or set(result) != {"public", "name"}:
            raise ValueError("unexpected fields")
        public, fingerprint = remote.public_key(result["public"])
        ref = result["name"]
        if public != result["public"] or (name and ref != name):
            raise ValueError("mismatched public key")
        if not name and ref != f"og:{label}-{sshkeys.public_id(public)}":
            raise ValueError("mismatched identity")
        if ref.startswith("og:") and not ref.endswith("-" + sshkeys.public_id(public)):
            raise ValueError("key changed")
    except (ValueError, TypeError, UnsupportedAlgorithm, AttributeError) as exc:
        jobs.audit(operation, result="failed", code="ssh_key")
        raise rt.Blocked("ssh_key") from exc
    except rt.Blocked as exc:
        jobs.audit(
            operation,
            result="failed",
            code=exc.code if exc.code in {"timeout", "unavailable", "key_limit", "ssh_key"} else "internal",
        )
        raise
    jobs.audit(operation)
    return dict(name=ref, label=enrollment.key_title(ref), public=public, fingerprint=fingerprint)


@admin
def keys(request):
    items = rt.fresh("execbus/status.json")
    known = items.get("keys", [])
    usages = {}
    for key, alias in Host.objects.order_by("alias").values_list("key_name", "alias"):
        usages.setdefault(key, []).append(alias)
    rows = [
        dict(
            name=name,
            label=enrollment.key_title(name),
            managed=name.startswith("og:"),
            hosts=usages.get(name, []),
            available=name in known,
        )
        for name in sorted(set(known) | set(usages))
    ]
    return page(request, "keys", "hosts", "SSH 密钥", rows=rows, online=bool(items))


@admin
@require_POST
def key_info(request, create):
    field = "label" if create else "name"
    if set(request.POST) - {field, "csrfmiddlewaretoken"} or len(request.POST.getlist(field)) > 1:
        return _invalid()
    try:
        value = request.POST.get(field, "").strip()
        if create:
            if value and not sshkeys.LABEL.fullmatch(value):
                return _invalid("名称最多 24 位，可用字母、数字、下划线和短横线，以字母或数字开头。")
            result = _lookup(label=value or "opsguard")
        else:
            if not value or value not in rt.fresh("execbus/status.json").get("keys", []):
                return _invalid("密钥不可用，请刷新列表。")
            result = _lookup(name=value)
    except rt.Blocked as exc:
        return _unavailable(exc)
    return JsonResponse(result)


@admin
@require_POST
def install_command(request):
    form = forms.ConnectionForm(request.POST)
    if not form.is_valid():
        return _invalid(str(next(iter(form.errors.values()))[0]))
    data = form.cleaned_data
    alias = enrollment.alias_for(data["address"])
    try:
        info = _lookup(name=data["key_name"], label=alias[:24])
    except rt.Blocked as exc:
        return _unavailable(exc)
    commands = enrollment.commands(data["address"], data["port"], data["username"], info["public"])
    jobs.audit("key_command")
    return JsonResponse(info | commands | {"alias": alias})


@admin
@require_POST
@sensitive_post_parameters("host_key")
def host_identity(request):
    form = forms.HostIdentityForm(request.POST)
    if not form.is_valid():
        return _invalid(str(next(iter(form.errors.values()))[0]))
    return JsonResponse(
        {
            "fingerprint": form.instance.fingerprint,
            "public": form.cleaned_data["host_key"],
            "confirmation": enrollment.confirm(form.cleaned_data),
        }
    )
