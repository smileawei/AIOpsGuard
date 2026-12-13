"""Reviewer and executor processes. Only the reviewer holds the signing key."""

import os
import selectors
import socket
import sqlite3
import sys
import time
from base64 import b64decode, b64encode
from contextlib import ExitStack, closing

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import guard
import remote
import service
from ops import models_api as api
from ops import runtime as rt
from ops import sshkeys
from ops.runtime import Blocked, canonical

BUSES = {"review": "reviewbus", "execute": "execbus", "keys": "keybus"}


def binding(proposal):
    if type(proposal) is not dict or set(proposal) != {"run", "step", "model", "action", "incident"}:
        raise Blocked("policy")
    if type(proposal["run"]) is not str or type(proposal["step"]) is not int:
        raise Blocked("policy")
    g = rt.read("policy/access.json").get(proposal["run"])
    if (
        not g
        or g["source"] != "web"
        or g["id"] != proposal["run"]
        or rt.read("activity/live.json") != proposal
    ):
        raise Blocked("revoked")
    if (
        not 1 <= proposal["step"] <= g["limit"]
        or g["expires"] <= time.time()
        or g["mode"] not in ("diagnose", "probe")
    ):
        raise Blocked("expired")
    if (
        not api.ID.fullmatch(g["sre"])
        or not api.ID.fullmatch(g["review"])
        or g["sre"].casefold() == g["review"].casefold()
        or proposal["model"] != g["sre"]
    ):
        raise Blocked("identity")
    if g["mode"] == "probe" and (
        proposal["action"] != "health" or proposal["incident"] != "check" or proposal["step"] != 1
    ):
        raise Blocked("policy")
    try:
        req = guard.validate(
            dict(target=g["alias"], action=proposal["action"], incident=proposal["incident"])
        )
        if req["target"] == guard.LOCAL or req["action"] not in guard.ACTIONS:
            raise Blocked("policy")
    except (ValueError, TypeError) as exc:
        raise Blocked("policy") from exc
    return g, req


def reserve(role, grant, step):
    """Burn a step before any side effect. A crash cannot silently repeat a probe."""
    with closing(sqlite3.connect(rt.root() / role / "nonces.sqlite3", isolation_level=None, timeout=1)) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS consumed (id TEXT PRIMARY KEY,step INTEGER,expires INTEGER,ok INTEGER)"
        )
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM consumed WHERE expires<?", (int(time.time()) - 300,))
        row = db.execute("SELECT step,ok FROM consumed WHERE id=?", (grant["id"],)).fetchone()
        if (not row and step != 1) or (row and row != (step - 1, 1)):
            raise Blocked("replay")
        db.execute("INSERT OR REPLACE INTO consumed VALUES (?,?,?,0)", (grant["id"], step, grant["expires"]))
        db.commit()


def complete(role, grant, step):
    with closing(sqlite3.connect(rt.root() / role / "nonces.sqlite3", isolation_level=None, timeout=1)) as db:
        db.execute("UPDATE consumed SET ok=1 WHERE id=? AND step=?", (grant["id"], step))


def authorize(proposal):
    grant, req = binding(proposal)
    profile = rt.read("reviewcfg/profile.json")
    if (
        profile.get("role") != "review"
        or profile["revision"] != grant["review_rev"]
        or profile["expected"] != grant["review"]
    ):
        raise Blocked("revoked")
    reserve("reviewdb", grant, proposal["step"])
    messages = service.payload(req, profile["model"])["messages"]
    reported, decision = api.ask(
        profile, messages, timeout=min(20, grant["expires"] - time.time()), max_tokens=256
    )
    if reported != grant["review"]:
        raise Blocked("identity")
    if decision != "ALLOW":
        raise Blocked("denied")
    if binding(proposal)[0] != grant:
        raise Blocked("revoked")
    body = {"grant": grant, "proposal": proposal, "until": min(grant["expires"], int(time.time()) + 15)}
    signature = Ed25519PrivateKey.from_private_bytes(rt.secret("sign")).sign(canonical(body))
    complete("reviewdb", grant, proposal["step"])
    return {"body": body, "signature": b64encode(signature).decode()}


def execute(ticket):
    try:
        if type(ticket) is not dict or set(ticket) != {"body", "signature"}:
            raise Blocked("signature")
        body = ticket["body"]
        Ed25519PublicKey.from_public_bytes(rt.secret("verify")).verify(
            b64decode(ticket["signature"], validate=True), canonical(body)
        )
        if body["until"] <= time.time():
            raise Blocked("expired")
        proposal = body["proposal"]
        grant, req = binding(proposal)
        if grant != body["grant"]:
            raise Blocked("revoked")
    except (KeyError, ValueError, TypeError, InvalidSignature) as exc:
        raise Blocked("signature") from exc
    host = rt.read("inventory/hosts.json").get(grant["host"])
    if not host or host["revision"] != grant["host_rev"] or host["alias"] != grant["alias"]:
        raise Blocked("revoked")
    reserve("execdb", grant, proposal["step"])

    def before_connect():
        if binding(proposal)[0] != grant or rt.read("inventory/hosts.json").get(grant["host"]) != host:
            raise Blocked("revoked")
        if time.time() >= body["until"]:
            raise Blocked("expired")

    try:
        key_dir, name = sshkeys.location(host.get("key_name"))
        data = remote.probe(
            host | {"key_name": name},
            req["action"],
            key_dir,
            min(9, body["until"] - time.time()),
            before_connect=before_connect,
        )
        service.checked(req["action"], data)
    except remote.ProbeError as exc:
        if str(exc) == "unsupported":
            # The authorized call ran; missing kernel features are a valid observation.
            complete("execdb", grant, proposal["step"])
        raise Blocked(str(exc)) from exc
    except TimeoutError as exc:
        raise Blocked("timeout") from exc
    except OSError as exc:
        raise Blocked("ssh_unreachable") from exc
    except ValueError as exc:
        raise Blocked("metric") from exc
    complete("execdb", grant, proposal["step"])
    return data


def receive(conn):
    buf = bytearray()
    while len(buf) <= 8192:
        data = conn.recv(8193 - len(buf))
        if not data:
            return guard.unique_json(buf.decode("ascii"))
        buf.extend(data)
    raise Blocked("size")


def call(role, payload, timeout):
    if timeout <= 0:
        raise Blocked("timeout")
    try:
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(timeout)
            conn.connect(str(rt.root() / BUSES[role] / "service.sock"))
            conn.sendall(canonical(payload))
            conn.shutdown(socket.SHUT_WR)
            reply = receive(conn)
        if "error" in reply:
            raise Blocked(reply["error"])
        return reply["data"]
    except TimeoutError as exc:
        raise Blocked("timeout") from exc
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Blocked("unavailable") from exc


def key_admin(request):
    result = sshkeys.request(request)
    if request["action"] == "create":
        rt.heartbeat("execbus/status.json", keys=sshkeys.names())
    return result


def _respond(server, role, handler):
    try:
        conn, _ = server.accept()
    except (BlockingIOError, ConnectionAbortedError):
        return
    with conn:
        conn.settimeout(2)
        try:
            with rt.limit({"review": 24, "execute": 11, "keys": 3}[role]):
                reply = {"data": handler(receive(conn))}
        except Blocked as exc:
            reply = {"error": exc.code}
        except TimeoutError:
            reply = {"error": "timeout"}
        except Exception as exc:
            print(role, "blocked", type(exc).__name__, file=sys.stderr, flush=True)
            reply = {"error": "unavailable"}
        try:
            conn.sendall(canonical(reply))
        except OSError:
            pass


def serve(role):
    # Only Web and Executor can access keybus. The worker-facing socket accepts
    # signed measurement tickets exclusively, even during enrollment.
    handlers = {"review": {"review": authorize}, "execute": {"execute": execute, "keys": key_admin}}[role]
    with ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        for service_name, handler in handlers.items():
            path = rt.root() / BUSES[service_name] / "service.sock"
            if path.is_socket():
                path.unlink()
            server = stack.enter_context(socket.socket(socket.AF_UNIX))
            server.bind(str(path))
            path.chmod(0o600)
            server.listen(4)
            server.setblocking(False)
            selector.register(server, selectors.EVENT_READ, (service_name, handler))
        last = 0
        while True:
            if time.monotonic() - last >= 5:
                data = {"keys": sshkeys.names()} if role == "execute" else {}
                rt.heartbeat(BUSES[role] + "/status.json", **data)
                last = time.monotonic()
            for selected, _ in selector.select(2):
                _respond(selected.fileobj, *selected.data)


if __name__ == "__main__":
    os.umask(0o077)
    serve(sys.argv[1])
