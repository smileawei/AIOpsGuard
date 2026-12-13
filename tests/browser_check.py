"""Drive only the isolated Compose fixtures. No real servers or credentials."""

import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from playwright.sync_api import expect, sync_playwright

PORT = int(os.environ["OPSGUARD_PORT"])
BASE = f"http://127.0.0.1:{PORT}"
assert os.environ["COMPOSE_PROJECT_NAME"].startswith("opsguard_isolated_")
assert "tests/compose.test.yaml" in os.environ["COMPOSE_FILE"]
DEST = Path(os.environ.get("OPSGUARD_PREVIEWS", ".work"))
DEST.mkdir(parents=True, exist_ok=True)
PUBLIC = (
    Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
)


def login(tab, credentials):
    tab.goto(BASE + "/login/")
    snapshot(tab, "login")
    tab.fill("#login-user", credentials[0])
    tab.fill("#login-pw", credentials[1])
    tab.locator(".login-box button").click()
    expect(tab).to_have_url(BASE + "/")
    expect(tab.locator(".topbar .running-state")).to_have_text("系统正常")


def snapshot(tab, name):
    tab.screenshot(path=DEST / (name + ".png"), full_page=True)
    sizes = tab.evaluate("[document.documentElement.scrollWidth,innerWidth]")
    assert sizes[0] <= sizes[1], (name, sizes)


def confirm(tab):
    tab.locator("dialog button[value=confirm]").click()


def configure(tab):
    tab.goto(BASE + "/hosts/")
    if tab.locator(".data tr").count() < 2:
        tab.goto(BASE + "/hosts/new/")
        tab.fill("#id_alias", "edge-01")
        tab.fill("#id_username", "monitor")
        tab.fill("#id_address", "192.0.2.11")
        tab.select_option("#id_key_name", "monitor_demo")
        tab.fill("#id_host_key", PUBLIC)
        tab.locator("main form .btn.primary").click()
        expect(tab).to_have_url(BASE + "/hosts/")
    for role, label in [("sre", "现场分析"), ("review", "独立安全审核")]:
        tab.goto(BASE + "/models/")
        if tab.get_by_text(label, exact=True).count():
            continue
        tab.goto(BASE + "/models/new/?role=" + role)
        tab.fill("#id_name", label)
        tab.fill("#id_endpoint", "http://modelstub:9088/v1")
        tab.locator("#id_internal").check()
        tab.fill("#id_model", role + "-test")
        tab.fill("#id_expected", role + "-test-actual")
        tab.fill("#id_api_key", "test-only-" + role + "-test")
        tab.locator("main form .btn.primary").click()
        expect(tab).to_have_url(BASE + "/models/")
    tab.get_by_role("button", name="测试").first.click()
    confirm(tab)
    expect(tab.locator(".notice.success")).to_contain_text("连接成功")
    print("Host, profiles and model identity verified", flush=True)


def run(tab, question):
    tab.goto(BASE + "/diagnose/")
    tab.select_option("#id_host", label="edge-01")
    tab.fill("#id_question", question)
    tab.locator("main form .btn.primary").click()
    tab.wait_for_url("**/sessions/*/")
    return tab.url


def exercise(tab):
    link = run(tab, "应用响应时间明显变长，能帮我检查这台服务器的负载吗？")
    expect(tab.locator(".session")).to_have_attribute("data-busy", "0", timeout=20000)
    expect(tab.locator(".turn .badge").last).to_have_text("已完成")
    expect(tab.locator(".evidence .event.evidence")).to_have_count(2)
    expect(tab.locator(".event.ALLOW")).to_have_count(2)
    snapshot(tab, "diagnostic")
    tab.fill("#reply", "哪项证据表明 CPU 有压力？")
    tab.get_by_role("button", name="发送追问").click()
    expect(tab.locator(".turn")).to_have_count(2)
    expect(tab.locator(".session")).to_have_attribute("data-busy", "0", timeout=16000)
    expect(tab.locator(".turn").last).to_contain_text("上轮 CPU")
    with tab.expect_download() as download:
        tab.get_by_text("导出报告").click()
    report = download.value.path().read_text()
    assert "84%" in report and "E2" in report and "test-only-" not in report
    print("Multi-round, follow-up and export verified", flush=True)
    tab.goto(BASE + "/hosts/")
    tab.get_by_role("button", name="验证").click()
    confirm(tab)
    expect(tab.locator(".answer")).to_contain_text("连接验证成功", timeout=15000)
    run(tab, "测试拒绝")
    expect(tab.locator(".turn .badge")).to_have_text("审核拒绝", timeout=15000)
    expect(tab.locator(".event.evidence")).to_have_count(0)
    run(tab, "测试取消")
    tab.get_by_role("button", name="取消任务").click()
    expect(tab.locator(".turn .badge")).to_have_text("已取消", timeout=10000)
    print("Connection probe, denial and cancellation verified", flush=True)
    return link


def responsive(tab, link):
    for width, theme in [(1440, "light"), (390, "dark"), (320, "light"), (820, "light")]:
        tab.set_viewport_size({"width": width, "height": 920})
        if tab.locator("html").get_attribute("data-theme") != theme:
            tab.locator("button.theme").click()
        for path in [
            "/",
            "/hosts/",
            "/models/",
            "/diagnose/",
            "/history/",
            "/settings/",
            "/audit/",
            "/models/new/",
            "/hosts/new/",
            link,
        ]:
            tab.goto(BASE + path if path.startswith("/") else path)
            assert tab.locator("main").count() == 1
            name = path.strip("/").replace("/", "-") or "dashboard"
            snapshot(tab, f"{width}-" + ("session" if path == link else name))
        if width <= 820:
            tab.locator("#menu").click()
            tab.locator("nav a[href='/history/']").click()
            expect(tab).to_have_url(BASE + "/history/")
    print("Responsive desktop, tablet, mobile and dark mode verified", flush=True)


def main():
    credentials = sys.stdin.read().splitlines()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.getenv("CHROME_BIN", "/usr/bin/google-chrome"), headless=True
        )
        tab = browser.new_page(viewport={"width": 1410, "height": 950}, locale="zh-CN", color_scheme="light")
        tab.set_default_timeout(8000)
        errors = []
        tab.on("pageerror", lambda exc: errors.append(str(exc)))
        tab.on("response", lambda r: errors.append((r.status, r.url)) if r.status >= 400 else None)
        try:
            login(tab, credentials)
            configure(tab)
            link = exercise(tab)
            responsive(tab, link)
            tab.goto(BASE + "/")
            tab.locator(".account summary").click()
            tab.get_by_role("button", name="退出登录").click()
            expect(tab).to_have_url(BASE + "/login/")
            assert not errors, errors
        except Exception:
            print("Current page", tab.url, "Browser errors", errors, flush=True)
            tab.screenshot(path=DEST / "failure.png", full_page=True)
            raise
        finally:
            browser.close()


if __name__ == "__main__":
    main()
