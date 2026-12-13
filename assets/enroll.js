"use strict";

(() => {
  const byId = id => document.getElementById(id);
  const csrf = document.querySelector("input[name=csrfmiddlewaretoken]").value;

  function message(id, text, error = false) {
    const el = byId(id);
    el.textContent = text;
    el.classList.toggle("failure", error);
  }

  async function request(path, data) {
    const response = await fetch(path, {
      method: "POST", credentials: "same-origin", mode: "same-origin",
      redirect: "error", cache: "no-store", signal: AbortSignal.timeout(18000),
      headers: {"X-CSRFToken": csrf}, body: new URLSearchParams(data)
    });
    if (response.status === 403) throw Error("页面已过期，请刷新后重试。");
    if (!response.headers.get("Content-Type")?.includes("application/json")) throw Error();
    const result = await response.json();
    if (!response.ok) throw Error(result.error || "请检查输入内容。");
    return result;
  }

  function failure(error) {
    if (error.name === "TimeoutError") return "请求超时，请先在 SSH 密钥页查看结果。";
    return error.name === "Error" && error.message ? error.message : "无法完成请求，请确认网络及登录状态。";
  }

  async function copy(text) {
    // LAN HTTP pages may have no Clipboard API. Keep a manual selection fallback.
    if (!text) return false;
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {}
    }
    const field = document.createElement("textarea");
    field.className = "copy-source";
    field.readOnly = true;
    field.value = text;
    document.body.append(field);
    try {
      field.select();
      field.setSelectionRange(0, text.length);
      return document.execCommand("copy");
    } catch (_) {
      return false;
    } finally {
      field.remove();
    }
  }

  const manager = byId("key-manager");
  if (manager) {
    const create = byId("create-key");
    const detail = byId("public-detail");
    const table = byId("key-table");
    let busy = false;
    function addRow(result) {
      const row = table.tBodies[0].insertRow(0);
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.key = result.name;
      button.className = "link";
      button.textContent = "查看公钥";
      const values = [result.label, "执行端生成", "尚未关联", button];
      for (const [index, val] of values.entries()) {
        const cell = row.insertCell();
        cell.dataset.label = table.tHead.rows[0].cells[index].textContent;
        cell.append(val);
      }
      table.hidden = false;
      byId("no-keys").hidden = true;
      byId("key-count").textContent = table.tBodies[0].rows.length;
    }
    async function show(button, key = "") {
      if (busy) return;
      busy = button.disabled = true;
      detail.hidden = true;
      message("public-state", "");
      message("key-status", key ? "正在读取公钥…" : "正在执行端生成密钥…");
      try {
        const result = key
          ? await request(manager.dataset.public, {name: key})
          : await request(create.action, {label: create.elements.label.value.trim()});
        if (!key) {
          addRow(result);
          create.reset();
        }
        byId("public-label").textContent = result.label;
        byId("login-fingerprint").textContent = result.fingerprint;
        byId("login-public").textContent = result.public;
        byId("use-key").href = manager.dataset.new + "?key=" + encodeURIComponent(result.name);
        detail.hidden = false;
        message("key-status", key ? "" : "专用密钥已生成，私钥已保存在执行端。");
        detail.scrollIntoView({block: "nearest"});
      } catch (error) {
        message("key-status", failure(error), true);
      } finally {
        busy = button.disabled = false;
      }
    }
    table.addEventListener("click", event => {
      const button = event.target.closest("[data-key]");
      if (button) show(button, button.dataset.key);
    });
    create.addEventListener("submit", event => {
      event.preventDefault();
      show(create.querySelector("button"));
    });
    byId("copy-public").addEventListener("click", async () => {
      const copied = await copy(byId("login-public").textContent);
      message("public-state", copied ? "登录公钥已复制。" : "浏览器不允许复制，请手动选择上方公钥。", !copied);
    });
    return;
  }

  const host = byId("host-editor");
  if (!host) return;
  const form = host.closest("form");
  const save = form.querySelector(".actions .primary");
  const key = byId("id_key_name");
  const address = byId("id_address");
  const port = byId("id_port");
  const user = byId("id_username");
  const alias = byId("id_alias");
  const publicKey = byId("id_host_key");
  const proof = byId("id_confirmation");
  const confirm = byId("id_confirmed");
  const generate = byId("make-command");
  const panel = byId("installer");
  let version = 0;
  let preview = 0;
  let timer;
  let instructions;
  let mode = "ssh";

  function target() {
    return {address: address.value.trim(), username: user.value.trim(), port: port.value, key_name: key.value};
  }

  function resetProof() {
    preview++;
    clearTimeout(timer);
    byId("host-id").hidden = true;
    byId("host-fingerprint").textContent = "";
    confirm.checked = false;
    save.disabled = confirm.disabled = true;
    proof.value = "";
    message("fingerprint-state", "");
  }

  function updateKeyHint() {
    message("cmd-status", key.value ? "使用所选密钥。已安装公钥的主机可直接核对指纹。" :
      "点击时在执行端生成一把专用密钥。私钥留在执行端，后台不会登录目标机。");
  }

  function resetTarget() {
    version++;
    instructions = null;
    panel.hidden = true;
    byId("install-command").value = "";
    byId("command-details").open = false;
    publicKey.value = "";
    alias.placeholder = "可选，留空按地址生成";
    updateKeyHint();
    resetProof();
  }

  function renderCommand() {
    if (!instructions) return;
    for (const btn of panel.querySelectorAll("[data-mode]")) {
      btn.setAttribute("aria-pressed", String(btn.dataset.mode === mode));
    }
    const info = target();
    const dest = info.address.includes(":") ? "[" + info.address + "]" : info.address;
    byId("target-label").textContent = info.username + "@" + dest + ":" + info.port;
    byId("install-command").value = instructions[mode];
    message("copy-state", "");
    message("mode-hint", (mode === "ssh" ?
      "在能登录目标机的本机终端执行。首次连接请先核对 SSH 指纹。" :
      "在已登录的目标机执行，请核对服务器与当前账号。") +
      "命令会向 ~/.ssh/authorized_keys 追加受限公钥。执行后将最后一行粘贴到下方。");
    panel.hidden = false;
  }

  async function makeCommand() {
    if (generate.disabled || ![address, user, port].every(el => el.reportValidity())) return;
    const current = ++version;
    const fields = target();
    generate.disabled = true;
    generate.querySelector("span").textContent = "正在生成…";
    message("cmd-status", "正在读取执行端公钥…");
    try {
      const data = await request(host.dataset.command, fields);
      if (current !== version) return;
      if (!fields.key_name) {
        key.add(new Option(data.label, data.name, false, true));
        key.value = data.name;
      }
      instructions = data;
      alias.placeholder = data.alias;
      message("cmd-status", (fields.key_name ? "已选用现有密钥" : "专用密钥已生成") + "，请复制下方命令到终端执行。");
      renderCommand();
      if (publicKey.value.trim()) checkIdentity();
    } catch (error) {
      if (current === version) message("cmd-status", failure(error), true);
    } finally {
      generate.disabled = false;
      generate.querySelector("span").textContent = "生成安装命令";
    }
  }

  async function checkIdentity() {
    resetProof();
    const current = preview;
    const text = publicKey.value.trim();
    if (!text) return;
    if (!key.value) {
      message("fingerprint-state", "请先生成安装命令或选择已有密钥。", true);
      return;
    }
    if (!/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))\s/.test(text) ||
        /[\r\n]/.test(text) || text.toUpperCase().includes("PRIVATE KEY")) {
      message("fingerprint-state", "请只粘贴一行 SSH 主机公钥，不能包含私钥或其他命令。", true);
      return;
    }
    message("fingerprint-state", "正在计算主机指纹…");
    try {
      const result = await request(host.dataset.identity, {...target(), host_key: text});
      if (current !== preview) return;
      proof.value = result.confirmation;
      byId("host-fingerprint").textContent = result.fingerprint;
      byId("changed-host").hidden = !host.dataset.previous || host.dataset.previous === result.fingerprint;
      byId("host-id").hidden = false;
      confirm.disabled = false;
      message("fingerprint-state", "");
    } catch (error) {
      if (current === preview) message("fingerprint-state", failure(error), true);
    }
  }

  for (const field of [address, user, port]) field.addEventListener("input", resetTarget);
  key.addEventListener("change", resetTarget);
  generate.addEventListener("click", makeCommand);
  for (const btn of panel.querySelectorAll("[data-mode]")) {
    btn.addEventListener("click", () => {
      mode = btn.dataset.mode;
      renderCommand();
    });
  }
  byId("copy-command").addEventListener("click", async () => {
    const field = byId("install-command");
    if (await copy(field.value)) {
      message("copy-state", "已复制安装命令，请在" + (mode === "ssh" ? "本机" : "目标机") + "终端执行。");
    } else {
      byId("command-details").open = true;
      field.select();
      message("copy-state", "浏览器不允许自动复制，已为你选中完整命令。", true);
    }
  });
  publicKey.addEventListener("input", () => {
    resetProof();
    timer = setTimeout(checkIdentity, 240);
  });
  confirm.addEventListener("change", () => { save.disabled = !(confirm.checked && proof.value); });
  form.addEventListener("submit", event => {
    if (!(proof.value && confirm.checked)) event.preventDefault();
  });
  updateKeyHint();
  checkIdentity();
})();
