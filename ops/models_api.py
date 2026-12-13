"""One HTTPS request to a checked, pinned address. No redirects, retries, tools or ambient proxies."""

import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit

import urllib3

from guard import unique_json
from ops.runtime import Blocked, canonical, open_seal
from remote import destination
from service import content

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,159}")
INTERNAL = tuple(
    ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
MAX_REPLY = 131072
MAX_CATALOG = 4 * 1024 * 1024
MAX_MODELS = 4096


def private(ip):
    return any(ip in block for block in INTERNAL)


def endpoint(value, internal):
    if not isinstance(value, str) or not value.isascii() or re.search(r"[\x00-\x20\\?#@%]", value):
        raise ValueError("url")
    url = urlsplit(value)
    if url.scheme not in (("https", "http") if internal else ("https",)) or not url.hostname or url.port == 0:
        raise ValueError("url")
    if url.netloc.endswith(":"):
        raise ValueError("port")
    host = destination(url.hostname)
    if not re.fullmatch(r"(?:/[a-zA-Z0-9._~-]+)*/?", url.path) or any(
        x in (".", "..") for x in url.path.split("/")
    ):
        raise ValueError("path")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if not internal and (host == "host.docker.internal" or "." not in host):
            raise ValueError("internal")
    else:
        if not (private(ip) if internal else ip.is_global):
            raise ValueError("network")
    return value.rstrip("/")


def resolved(host, port, internal):
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        selected = []
        for row in addresses:
            ip = ipaddress.ip_address(destination(row[4][0]))
            if not (private(ip) if internal else ip.is_global):
                raise Blocked("network")
            selected.append(str(ip))
        if not selected:
            raise Blocked("network")
        return selected[0]
    except (ValueError, OSError) as exc:
        raise Blocked("network") from exc


def parse(profile, data):
    try:
        response = unique_json(data.decode("utf-8"))
        if (
            not isinstance(response, dict)
            or response.get("model") != profile["expected"]
            or not ID.fullmatch(profile["expected"])
        ):
            raise Blocked("identity")
        return response["model"], content(response)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError) as exc:
        raise Blocked("model_output") from exc


def _request(base, internal, key, timeout, *, body=None):
    """Only GET /models and POST /chat/completions may leave this client."""
    if timeout <= 0:
        raise Blocked("timeout")
    listing = body is None
    maximum = MAX_CATALOG if listing else MAX_REPLY
    url = urlsplit(endpoint(base, internal))
    port = url.port or (443 if url.scheme == "https" else 80)
    address = resolved(url.hostname, port, internal)
    headers = {
        "Host": url.netloc,
        "Accept": "application/json",
        "Accept-Encoding": "identity",
    }
    if not listing:
        headers["Content-Type"] = "application/json"
    if key:
        headers["Authorization"] = "Bearer " + key
    kw = {"port": port, "timeout": urllib3.Timeout(total=timeout, connect=min(5, timeout)), "retries": False}
    if url.scheme == "https":
        pool = urllib3.HTTPSConnectionPool(
            address,
            **kw,
            server_hostname=url.hostname,
            assert_hostname=url.hostname,
            ssl_context=ssl.create_default_context(),
        )
    else:
        pool = urllib3.HTTPConnectionPool(address, **kw)
    try:
        with pool:
            result = pool.urlopen(
                "GET" if listing else "POST",
                url.path + ("/models" if listing else "/chat/completions"),
                body=body,
                headers=headers,
                retries=False,
                redirect=False,
                preload_content=False,
                decode_content=False,
            )
            try:
                if result.status in (401, 403):
                    raise Blocked("model_key")
                if listing and result.status in (404, 405, 501):
                    raise Blocked("catalog_unsupported")
                if result.status == 429:
                    raise Blocked("rate")
                if result.status != 200 or result.headers.get("Content-Encoding", "identity") != "identity":
                    raise Blocked("model_http")
                data = result.read(maximum + 1, decode_content=False)
                if len(data) > maximum:
                    raise Blocked("size" if listing else "model_output")
            finally:
                result.close()
    except (urllib3.exceptions.TimeoutError, TimeoutError) as exc:
        raise Blocked("timeout") from exc
    except (urllib3.exceptions.HTTPError, OSError) as exc:
        raise Blocked("network") from exc
    return data


def list_models(base, internal, key, *, timeout=10):
    raw = _request(base, internal, key, timeout)
    try:
        obj = unique_json(raw.decode("utf-8"))
        rows = obj["data"]
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        raise Blocked("catalog_format") from exc
    if type(rows) is not list:
        raise Blocked("catalog_format")
    if len(rows) > MAX_MODELS:
        raise Blocked("size")
    models = {}
    for row in rows:
        if type(row) is not dict:
            continue
        name = row.get("id")
        if not isinstance(name, str) or not ID.fullmatch(name):
            continue
        if name == key or (len(key) >= 8 and key in name):
            continue
        created = row.get("created")
        stamp = created if type(created) is int and 0 < created < 2**63 else 0
        models[name] = max(stamp, models.get(name, 0))
    if not models:
        raise Blocked("catalog_empty" if not rows else "catalog_format")
    return sorted(models, key=lambda name: (-models[name], name.casefold(), name))


def ask(profile, messages, *, timeout=25, max_tokens=1500):
    if timeout <= 0:
        raise Blocked("timeout")
    key = open_seal(profile["role"], profile["token"], f"profile:{profile['id']}:{profile['revision']}")
    limit_name = "max_completion_tokens" if profile.get("completion_limit") else "max_tokens"
    body = canonical(
        {"model": profile["model"], "messages": messages, limit_name: max_tokens, "stream": False}
    )
    if len(body) > 262144:
        raise Blocked("context")
    data = _request(profile["endpoint"], profile["internal"], key, timeout, body=body)
    return parse(profile, data)
