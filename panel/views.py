import hashlib
import json
from datetime import date, timedelta
from functools import wraps

from django.contrib import auth, messages
from django.contrib.auth.forms import AuthenticationForm, PasswordChangeForm
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, OuterRef, Subquery
from django.db.models.functions import TruncDate
from django.http import Http404, HttpResponse, JsonResponse
from django.http.request import split_domain_port
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_http_methods, require_POST

from ops import models_api
from ops import runtime as rt

from . import enrollment, forms, jobs
from .models import OPEN, Audit, Conversation, Host, LoginAttempt, Preferences, Profile, Run, uid
from .text import ACTIONS, REPORT_LABELS, STATES, error, metrics


def admin(view):
    @wraps(view)
    def secured(request, *args, **kwargs):
        if not (request.user.is_authenticated and request.user.is_active and request.user.is_superuser):
            return redirect("login")
        return view(request, *args, **kwargs)

    return secured


def page(request, name, section, title, **context):
    host, _ = split_domain_port(request.get_host())
    context["insecure_network"] = not request.is_secure() and host not in ("127.0.0.1", "localhost", "[::1]")
    return render(request, name + ".html", dict(section=section, title=title, **context))


def paginate(request, rows):
    query = request.GET.copy()
    query.pop("page", None)
    return dict(page=Paginator(rows, 15).get_page(request.GET.get("page")), query=query.urlencode())


@require_http_methods(["GET", "POST"])
def login(request):
    if request.user.is_authenticated and request.user.is_superuser:
        return redirect("home")
    form = AuthenticationForm(request, data=request.POST if request.method == "POST" else None)
    status = 200
    if request.method == "POST":
        # Reserve a slot atomically before checking the password, across Gunicorn workers.
        ident = hashlib.sha256(request.META.get("REMOTE_ADDR", "").encode()).hexdigest()
        with transaction.atomic():
            row, _ = LoginAttempt.objects.get_or_create(address=ident)
            now = timezone.now()
            if now - row.start > timedelta(minutes=5):
                row.start = now
                row.count = 0
            if row.count >= 5:
                status = 429
            else:
                row.count += 1
                row.save()
        if status != 429:
            if form.is_valid() and form.get_user().is_superuser:
                auth.login(request, form.get_user())
                LoginAttempt.objects.filter(pk=ident).delete()
                jobs.audit("login")
                return redirect("home")
            jobs.audit("login", result="failed")
    return render(
        request, "login.html", {"limited": status == 429, "invalid": request.method == "POST"}, status=status
    )


@admin
@require_POST
def logout(request):
    jobs.audit("logout")
    auth.logout(request)
    return redirect("login")


def health(request):
    return HttpResponse("ok", content_type="text/plain")


def display_session(s):
    run = getattr(s, "latest", None) or s.runs.order_by("-created").first()
    s.last = run
    s.label = run.prompt if run else "空会话"
    return s


def audit_display(record):
    record.label = ACTIONS.get(record.action, record.action)
    record.state = STATES.get(record.result, record.result)
    record.detail = error(record.code)
    return record


@admin
def home(request):
    today = timezone.localdate()
    first = today - timedelta(days=6)
    runs = Run.objects.all()
    counts = {
        r["day"]: r["n"]
        for r in runs.filter(created__date__gte=first)
        .annotate(day=TruncDate("created"))
        .values("day")
        .annotate(n=Count("pk"))
    }
    chart = []
    for i in range(7):
        day = first + timedelta(days=i)
        n = counts.get(day, 0)
        h = int(82 * n / max(counts.values(), default=1))
        chart.append(dict(day=day, n=n, height=h, y=108 - h, x=i * 48 + 11, center=i * 48 + 24))
    sre, review = jobs.active()
    enabled = Host.objects.filter(enabled=True).count()
    return page(
        request,
        "home",
        "home",
        "工作台",
        total=Host.objects.count(),
        enabled=enabled,
        sre=sre,
        review=review,
        configured=jobs.pair_valid(sre, review),
        chart=chart,
        week=sum(counts.values()),
        in_progress=runs.filter(status__in=OPEN).count(),
        done=runs.filter(status="done").count(),
        denied=runs.filter(status="denied").count(),
        recent=[display_session(s) for s in Conversation.objects.order_by("-updated")[:5]],
        rejected=[
            audit_display(a)
            for a in Audit.objects.filter(result="denied").exclude(action="finish").order_by("-created")[:4]
        ],
    )


@admin
def hosts(request):
    q = request.GET.get("q", "").strip()[:64]
    latest = Run.objects.filter(conversation__host=OuterRef("pk")).order_by("-created")
    rows = (
        Host.objects.filter(alias__icontains=q)
        .annotate(
            recent=Subquery(latest.values("created")[:1]),
            state=Subquery(latest.values("status")[:1]),
            thread=Subquery(latest.values("conversation_id")[:1]),
        )
        .order_by("alias")
    )
    pages = paginate(request, rows)
    for row in pages["page"]:
        row.status = STATES.get(row.state, "暂无记录")
        row.key_label = enrollment.key_title(row.key_name)
    return page(request, "hosts", "hosts", "主机管理", q=q, **pages)


@admin
@sensitive_post_parameters("host_key")
@transaction.atomic
def edit_host(request, pk=None):
    host = get_object_or_404(Host, pk=pk) if pk else None
    previous_fingerprint = host.fingerprint if host else ""
    form = forms.HostForm(request.POST if request.method == "POST" else None, instance=host)
    if not host and not form.is_bound and request.GET.get("key") in form.keys:
        form.initial["key_name"] = request.GET["key"]
    if request.method == "POST" and form.is_valid():
        obj = form.save(commit=False)
        obj.revision = uid()
        obj.save()
        jobs.audit("host_save", alias=obj.alias)
        jobs.publish()
        messages.success(request, "主机已保存，可信公钥已固定。")
        return redirect("hosts")
    return page(
        request,
        "edit",
        "hosts",
        "编辑主机" if pk else "添加主机",
        form=form,
        host=host,
        previous_fingerprint=previous_fingerprint,
        back="hosts",
    )


def submit(request, host, question, **kwargs):
    try:
        run = jobs.submit(host, question, **kwargs)
    except rt.Blocked as exc:
        messages.error(request, error(exc.code))
        if kwargs.get("conversation_id"):
            return redirect("session", pk=kwargs["conversation_id"])
        return redirect("hosts" if kwargs.get("mode") == "probe" else "diagnose")
    return redirect("session", pk=run.conversation_id)


@admin
@require_POST
@transaction.atomic
def host_action(request, pk, action):
    host = get_object_or_404(Host, pk=pk)
    if action == "probe":
        return submit(request, host.pk, "验证主机连接并读取系统负载", mode="probe")
    if action == "toggle":
        host.enabled = not host.enabled
        host.revision = uid()
        host.save()
    elif action == "delete":
        host.delete()
    else:
        raise Http404()
    jobs.audit("host_" + action, alias=host.alias)
    jobs.publish()
    messages.success(request, "主机配置已更新。")
    return redirect("hosts")


@admin
def models(request):
    sre, review = jobs.active()
    return page(
        request,
        "models",
        "models",
        "模型管理",
        profiles=Profile.objects.order_by("role", "-active", "name"),
        sre=sre,
        review=review,
    )


@admin
@require_POST
@sensitive_post_parameters("api_key")
def discover_models(request, pk=None):
    profile = get_object_or_404(Profile, pk=pk) if pk else None
    allowed = set(forms.ModelAccessForm.base_fields) | {"csrfmiddlewaretoken", "revision"}
    if set(request.POST) - allowed or any(len(request.POST.getlist(k)) != 1 for k in request.POST):
        return JsonResponse({"error": "请求字段不正确，请刷新页面。"}, status=400)
    if request.POST.get("revision", "") != (profile.revision if profile else ""):
        return JsonResponse({"error": "配置已变更，请刷新页面后重试。"}, status=400)
    form = forms.ModelAccessForm(request.POST, instance=profile)
    if not form.is_valid():
        return JsonResponse({"error": str(next(iter(form.errors.values()))[0])}, status=400)
    data = form.cleaned_data
    try:
        with rt.limit(12):
            ids = models_api.list_models(data["endpoint"], data["internal"], data["api_key"])
    except (rt.Blocked, TimeoutError) as exc:
        code = exc.code if isinstance(exc, rt.Blocked) else "timeout"
        jobs.audit("model_list", result="failed", code=code)
        return JsonResponse({"error": error(code)}, status=502)
    jobs.audit("model_list")
    return JsonResponse({"models": ids})


@admin
@sensitive_post_parameters("api_key")
@transaction.atomic
def edit_profile(request, pk=None):
    profile = get_object_or_404(Profile, pk=pk) if pk else None
    form = forms.ProfileForm(
        request.POST if request.method == "POST" else None,
        instance=profile,
        initial={} if pk else {"role": "review" if request.GET.get("role") == "review" else "sre"},
    )
    if request.method == "POST" and form.is_valid():
        obj = form.save(commit=False)
        obj.set_token(form.cleaned_data["api_key"])
        if obj.active:
            Profile.objects.filter(role=obj.role, active=True).exclude(pk=obj.pk).update(active=False)
        obj.save()
        jobs.audit("model_save")
        jobs.publish()
        messages.success(request, "配置已加密保存，未调用模型。")
        return redirect("models")
    return page(
        request,
        "edit",
        "models",
        "编辑模型" if pk else "添加模型",
        form=form,
        back="models",
        providers=forms.PROVIDERS,
        profile=profile,
    )


@admin
@require_POST
def model_action(request, pk, action):
    if action == "test":
        profile = get_object_or_404(Profile, pk=pk)
        try:
            models_api.ask(
                profile.config(), [{"role": "user", "content": "Reply only OK."}], timeout=10, max_tokens=64
            )
            messages.success(request, "连接成功，接口返回的模型身份与配置一致。")
            jobs.audit("model_test")
        except rt.Blocked as exc:
            jobs.audit("model_test", result="failed", code=exc.code)
            messages.error(request, error(exc.code))
        return redirect("models")
    with transaction.atomic():
        profile = get_object_or_404(Profile, pk=pk)
        if action == "delete":
            profile.delete()
        elif action == "toggle":
            if not profile.active:
                other = Profile.objects.filter(active=True).exclude(role=profile.role).first()
                if other and not jobs.pair_valid(profile, other):
                    messages.error(request, error("identity"))
                    return redirect("models")
                Profile.objects.filter(role=profile.role, active=True).update(active=False)
            profile.active = not profile.active
            profile.save()
        else:
            raise Http404()
        jobs.audit("model_" + action)
        jobs.publish()
    messages.success(request, "模型配置已更新。")
    return redirect("models")


@admin
def diagnose(request):
    form = forms.NewDiagnosis(
        request.POST if request.method == "POST" else None, initial={"host": request.GET.get("host", "")}
    )
    if request.method == "POST" and form.is_valid():
        return submit(request, form.cleaned_data["host"].pk, form.cleaned_data["question"])
    sre, review = jobs.active()
    return page(
        request,
        "diagnose",
        "diagnose",
        "AI 诊断",
        form=form,
        sre=sre,
        review=review,
        limits=Preferences.load(),
        configured=jobs.pair_valid(sre, review),
        has_hosts=Host.objects.filter(enabled=True).exists(),
    )


@admin
def history(request):
    q = request.GET.get("q", "").strip()[:64]
    state = request.GET.get("status", "")
    rows = Conversation.objects.annotate(
        last_status=Subquery(
            Run.objects.filter(conversation=OuterRef("pk")).order_by("-created").values("status")[:1]
        ),
        turns=Count("runs"),
    ).order_by("-updated")
    if q:
        from django.db.models import Q

        rows = rows.filter(
            Q(alias__icontains=q) | Q(id__istartswith=q) | Q(runs__id__istartswith=q)
        ).distinct()
    if state in dict(Run._meta.get_field("status").choices):
        rows = rows.filter(last_status=state)
    pages = paginate(request, rows)
    for s in pages["page"]:
        display_session(s)
    return page(
        request,
        "history",
        "history",
        "诊断历史",
        q=q,
        state=state,
        states=Run._meta.get_field("status").choices,
        **pages,
    )


def transcript(conversation):
    turns = list(conversation.runs.order_by("created").prefetch_related("events"))
    count = 0
    for turn in turns:
        turn.problem = error(turn.code)
        turn.timeline = []
        for event in turn.events.all():
            data = event.payload
            event.value = data
            event.label = ACTIONS.get(data.get("action"), "")
            if event.kind == "report":
                turn.report = data
                turn.details = [
                    (label, data[key])
                    for key, label in REPORT_LABELS.items()
                    if key not in ("evidence", "confidence")
                ]
            else:
                turn.timeline.append(event)
                if event.kind == "evidence":
                    event.stats = metrics(data)
                    count += 1
    return dict(
        conversation=conversation, turns=turns, current=turns[-1] if turns else None, evidence_count=count
    )


@admin
def session(request, pk, fragment=False):
    conversation = get_object_or_404(Conversation.objects.select_related("host"), pk=pk)
    return page(
        request, "transcript" if fragment else "session", "diagnose", "诊断会话", **transcript(conversation)
    )


@admin
@require_POST
def reply(request, pk):
    conversation = get_object_or_404(Conversation, pk=pk)
    form = forms.Question(request.POST)
    if not form.is_valid():
        messages.error(request, "请输入 1 至 3000 字的追问内容。")
        return redirect("session", pk=pk)
    return submit(request, conversation.host_id, form.cleaned_data["question"], conversation_id=pk)


@admin
@require_POST
@transaction.atomic
def cancel(request, pk):
    run = get_object_or_404(Run, pk=pk)
    if run.busy:
        jobs.finish(run, "cancelled", "cancelled")
        jobs.publish()
    return redirect("session", pk=run.conversation_id)


@admin
@require_POST
@transaction.atomic
def clear(request, pk):
    conversation = get_object_or_404(Conversation, pk=pk)
    if conversation.runs.filter(status__in=OPEN).exists():
        messages.error(request, "请先取消正在进行的诊断。")
        return redirect("session", pk=pk)
    jobs.audit("clear", alias=conversation.alias)
    conversation.delete()
    jobs.publish()
    return redirect("history")


def plain(value):
    # Only literal plain text is placed into a Markdown code block.
    return str(value).replace("\x00", "").replace("`", "ˋ")


@admin
def report(request, pk):
    conversation = get_object_or_404(Conversation, pk=pk)
    parts = ["# OpsGuard · " + conversation.alias]
    for turn in transcript(conversation)["turns"]:
        parts.extend(
            [
                "## "
                + timezone.localtime(turn.created).strftime("%Y-%m-%d %H:%M:%S")
                + " · "
                + turn.get_status_display(),
                "请求编号 " + turn.pk,
                "\n```text\n" + plain(turn.prompt) + "\n```",
            ]
        )
        if turn.code:
            parts.append(error(turn.code))
        if hasattr(turn, "report"):
            for field, label in REPORT_LABELS.items():
                parts.append("### " + label + "\n\n```text\n" + plain(turn.report[field]) + "\n```")
        for event in turn.timeline:
            parts.append(
                "**"
                + event.label
                + "**\n\n```json\n"
                + json.dumps(event.value, ensure_ascii=False, indent=2)
                + "\n```"
            )
    jobs.audit("export", alias=conversation.alias)
    response = HttpResponse("\n\n".join(parts), content_type="text/markdown; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="opsguard-{pk}.md"'
    return response


@admin
def audit(request):
    rows = Audit.objects.order_by("-created")
    for field in ("alias", "run", "result", "code"):
        if value := request.GET.get(field, "").strip()[:48]:
            rows = rows.filter(**{field + "__istartswith" if field in ("alias", "run") else field: value})
    for field, comp in (("start", "gte"), ("end", "lte")):
        if value := request.GET.get(field):
            try:
                rows = rows.filter(**{"created__date__" + comp: date.fromisoformat(value)})
            except ValueError:
                rows = rows.none()
    pages = paginate(request, rows)
    for row in pages["page"]:
        audit_display(row)
    return page(request, "audit", "audit", "审计日志", states=STATES.items(), **pages)


@admin
def settings(request):
    prefs = Preferences.load()
    update = request.method == "POST" and request.POST.get("section") == "password"
    pw = PasswordChangeForm(request.user, request.POST if update else None)
    form = forms.PreferencesForm(
        request.POST if request.method == "POST" and not update else None, instance=prefs
    )
    if update and pw.is_valid():
        user = pw.save()
        auth.update_session_auth_hash(request, user)
        jobs.audit("password")
        messages.success(request, "管理员密码已更新。")
        return redirect("settings")
    if not update and request.method == "POST" and form.is_valid():
        form.save()
        jobs.audit("settings")
        messages.success(request, "设置已保存。新的预算将从下一轮诊断开始生效。")
        return redirect("settings")
    return page(request, "settings", "settings", "系统设置", form=form, pw=pw)


def error_page(request, exception=None, status=500):
    return render(request, "error.html", {"status": status}, status=status)
