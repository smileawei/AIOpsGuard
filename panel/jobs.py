"""Control plane. Only the web container may publish the three policy views."""

import time

from django.db import transaction
from django.utils import timezone

from ops import runtime as rt

from .models import OPEN, Audit, Conversation, Event, Host, Preferences, Profile, Run


def audit(action, *, run=None, alias="", result="ok", code=""):
    Audit.objects.create(
        action=action,
        alias=run.permit["alias"] if run else alias,
        run=run.pk if run else "",
        result=result,
        code=code,
    )


def pair_valid(sre, review):
    if not (sre and review):
        return False
    return {sre.expected.casefold(), sre.model.casefold()}.isdisjoint(
        {review.expected.casefold(), review.model.casefold()}
    )


def active():
    rows = {p.role: p for p in Profile.objects.filter(active=True)}
    return rows.get("sre"), rows.get("review")


def append(run, kind, value):
    event = Event(run=run, kind=kind)
    event.data = rt.seal("history", rt.canonical(value).decode(), f"event:{run.pk}:{event.pk}:{kind}")
    event.save(force_insert=True)
    return event


def finish(run, status, code=""):
    now = timezone.now()
    if Run.objects.filter(pk=run.pk, status__in=OPEN).update(status=status, finished=now, code=code):
        run.status = status
        run.code = code
        Conversation.objects.filter(pk=run.conversation_id).update(updated=now)
        audit("finish", run=run, result=status, code=code)


@transaction.atomic
def publish():
    hosts = {h.pk: h.target() for h in Host.objects.filter(enabled=True)}
    sre, review = active()
    allowed = {}
    for run in Run.objects.filter(status__in=OPEN):
        g = run.permit
        if (
            not pair_valid(sre, review)
            or hosts.get(g["host"], {}).get("revision") != g["host_rev"]
            or g["sre_rev"] != sre.revision
            or g["review_rev"] != review.revision
        ):
            finish(run, "cancelled", "revoked")
        elif g["expires"] <= time.time():
            finish(run, "failed", "timeout")
        else:
            allowed[run.pk] = g
    # Revoke removed entries before publishing new targets, then atomically grant new work.
    try:
        previous = rt.read("policy/access.json")
    except rt.Blocked:
        previous = {}
    rt.publish("policy/access.json", {k: v for k, v in allowed.items() if previous.get(k) == v})
    rt.publish("inventory/hosts.json", hosts)
    rt.publish("reviewcfg/profile.json", review.config() if review else {})
    rt.publish("policy/access.json", allowed)


@transaction.atomic
def submit(host_id, question, *, conversation_id=None, mode="diagnose"):
    host = Host.objects.filter(pk=host_id, enabled=True).first()
    if not host or mode not in ("probe", "diagnose"):
        raise rt.Blocked("host")
    sre, review = active()
    if not pair_valid(sre, review):
        raise rt.Blocked("models")
    if Run.objects.filter(status__in=OPEN).count() >= 16:
        raise rt.Blocked("busy")
    if conversation_id:
        conversation = Conversation.objects.filter(pk=conversation_id, host=host, mode="diagnose").first()
        if not conversation or not conversation.can_reply:
            raise rt.Blocked("revoked")
        if conversation.runs.filter(status__in=OPEN).exists():
            raise rt.Blocked("busy")
    else:
        conversation = Conversation.objects.create(
            host=host, alias=host.alias, host_revision=host.revision, mode=mode
        )
    settings = Preferences.load()
    run = Run(conversation=conversation)
    run.question = rt.seal("history", question, "question:" + run.pk)
    run.permit = dict(
        id=run.pk,
        thread=conversation.pk,
        source="web",
        mode=mode,
        host=host.pk,
        alias=host.alias,
        host_rev=host.revision,
        sre=sre.expected,
        review=review.expected,
        sre_rev=sre.revision,
        review_rev=review.revision,
        expires=int(time.time()) + settings.seconds,
        limit=1 if mode == "probe" else settings.steps,
    )
    run.save(force_insert=True)
    Conversation.objects.filter(pk=conversation.pk).update(updated=run.created)
    audit(mode, run=run, result="queued")
    publish()
    return run
