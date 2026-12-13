"use strict";

(() => {
  const editor = document.querySelector("#model-editor");
  if (!editor) return;
  const find = selector => editor.querySelector(selector);
  const form = editor.closest("form");
  const providers = JSON.parse(document.getElementById("provider-presets").textContent);
  const provider = find("#id_provider");
  const endpoint = find("#id_endpoint");
  const internal = find("#id_internal");
  const token = find("#id_api_key");
  const model = find("#id_model");
  const expected = find("#id_expected");
  const limit = find("#id_completion_limit");
  const load = find("#get-models");
  const status = find("#list-status");
  const toggle = find("#show-models");
  const list = find("#model-list");
  const hint = find("#model-hint");
  const originalHint = hint.textContent;
  let models = [];
  let cursor = -1;
  let pending = null;

  model.setAttribute("role", "combobox");
  model.setAttribute("aria-autocomplete", "list");
  model.setAttribute("aria-controls", list.id);
  model.setAttribute("aria-describedby", hint.id);
  token.setAttribute("aria-describedby", status.id);

  function notify(text, type = "") {
    status.textContent = text;
    status.dataset.type = type;
  }

  function expand(visible) {
    list.hidden = !visible;
    model.setAttribute("aria-expanded", String(visible));
    toggle.setAttribute("aria-expanded", String(visible));
    toggle.setAttribute("aria-label", visible ? "收起模型列表" : "展开模型列表");
    model.removeAttribute("aria-activedescendant");
    cursor = -1;
  }

  function loading(busy) {
    load.disabled = busy;
    load.setAttribute("aria-busy", String(busy));
    load.querySelector("span").textContent = busy ? "获取中…" : models.length ? "刷新列表" : "获取模型列表";
  }

  function invalidate() {
    pending?.abort();
    pending = null;
    models = [];
    expand(false);
    list.replaceChildren();
    toggle.hidden = true;
    hint.textContent = originalHint;
    loading(false);
    const reuse = editor.dataset.revision && editor.dataset.savedUrl === endpoint.value.trim().replace(/\/+$/, "") &&
      editor.dataset.savedInternal === (internal.checked ? "1" : "0");
    token.required = !reuse && !internal.checked;
    token.placeholder = reuse ? "留空使用此配置已保存的密钥" : internal.checked ? "无需认证时可留空" : "输入供应商的 API Key";
    find("#key-required").hidden = !token.required;
    notify(reuse && !token.value ? "可使用原密钥刷新列表，无需重新填写。" : "获取列表不会调用对话模型，也不会保存配置。");
  }

  function changeDestination() {
    const cleared = Boolean(token.value);
    token.value = "";
    model.value = "";
    expected.value = "";
    invalidate();
    if (cleared) notify("连接目标已变更，已清空输入的密钥。请确认地址后重新填写。");
  }

  function selectProvider(changed) {
    const preset = providers[provider.value];
    find("#custom-connection").hidden = Boolean(preset);
    find("#preset-address").hidden = !preset;
    find(".field-completion_limit").hidden = Boolean(preset);
    endpoint.required = !preset;
    if (preset || changed) {
      endpoint.value = preset?.endpoint || "";
      internal.checked = false;
      limit.checked = Boolean(preset?.completion_limit);
    }
    find("#preset-address span").textContent = endpoint.value;
    if (changed) changeDestination();
    else invalidate();
  }

  function highlight(index) {
    if (cursor !== -1) list.children[cursor]?.setAttribute("aria-selected", "false");
    cursor = index;
    const element = list.children[cursor];
    if (!element) return;
    element.setAttribute("aria-selected", "true");
    model.setAttribute("aria-activedescendant", element.id);
    element.scrollIntoView({block: "nearest"});
  }

  function render(filter) {
    const query = filter.trim().toLowerCase();
    const matches = query ? models.filter(id => id.toLowerCase().includes(query)) : models;
    const items = document.createDocumentFragment();
    for (const [index, id] of matches.entries()) {
      const option = document.createElement("li");
      option.id = "catalog-option-" + index;
      option.setAttribute("role", "option");
      option.setAttribute("aria-selected", "false");
      option.textContent = id;
      items.append(option);
    }
    list.replaceChildren(items);
    expand(matches.length > 0);
    list.scrollTop = 0;
    hint.textContent = matches.length ? "共 " + matches.length + " 个选项，可输入关键词筛选或用方向键选择。" :
      "列表中没有匹配项，仍可手动填写模型 ID。";
  }

  function choose(id) {
    if (id !== model.value) expected.value = "";
    model.value = id;
    expand(false);
    hint.textContent = "已选择 " + id + "。若返回 ID 不同，请在高级设置中指定。";
    model.focus({preventScroll: true});
  }

  async function discover() {
    if (pending || !endpoint.reportValidity() || !token.reportValidity()) return;
    invalidate();
    const controller = new AbortController();
    pending = controller;
    const timer = setTimeout(() => controller.abort(), 15000);
    const fields = new URLSearchParams({
      provider: provider.value,
      endpoint: endpoint.value,
      api_key: token.value,
      revision: editor.dataset.revision
    });
    if (internal.checked) fields.set("internal", "on");
    loading(true);
    notify("正在向供应商查询最新模型列表…");
    try {
      const response = await fetch(editor.dataset.discover, {
        method: "POST", body: fields, signal: controller.signal, cache: "no-store",
        credentials: "same-origin", mode: "same-origin", redirect: "error",
        headers: {"X-CSRFToken": form.elements.csrfmiddlewaretoken.value}
      });
      if (pending !== controller) return;
      if (response.status === 403) {
        notify("页面验证过期，请刷新并重新登录。", "error");
        return;
      }
      const data = await response.json();
      if (pending !== controller) return;
      if (!response.ok) {
        notify(data.error || "获取失败，请手动填写模型 ID。", "error");
        return;
      }
      models = data.models;
      notify("已获取 " + models.length + " 个模型。请选择支持文本对话的模型。", "success");
      toggle.hidden = false;
      render("");
      model.focus({preventScroll: true});
      model.select();
    } catch (error) {
      if (pending !== controller) return;
      notify(error.name === "AbortError" ? "查询超时，请稍后重试或手动填写。" :
        "无法获取列表，请检查网络或登录状态，也可手动填写模型 ID。", "error");
    } finally {
      clearTimeout(timer);
      if (pending === controller) {
        pending = null;
        loading(false);
      }
    }
  }

  provider.addEventListener("change", () => selectProvider(true));
  endpoint.addEventListener("input", changeDestination);
  internal.addEventListener("change", changeDestination);
  token.addEventListener("input", invalidate);
  token.addEventListener("keydown", event => {
    if (event.key === "Enter") {
      event.preventDefault();
      discover();
    }
  });
  load.addEventListener("click", discover);
  model.addEventListener("input", () => {
    expected.value = "";
    if (models.length) render(model.value);
  });
  model.addEventListener("click", () => {
    if (models.length && list.hidden) render("");
  });
  toggle.addEventListener("click", () => {
    if (list.hidden) render("");
    else expand(false);
    model.focus({preventScroll: true});
  });
  list.addEventListener("mousedown", event => event.preventDefault());
  list.addEventListener("click", event => {
    const option = event.target.closest("[role=option]");
    if (option) choose(option.textContent);
  });
  model.addEventListener("keydown", event => {
    if (!models.length) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      if (list.hidden) render("");
      const length = list.children.length;
      const next = event.key === "ArrowDown" ? (cursor + 1) % length : (cursor <= 0 ? length - 1 : cursor - 1);
      highlight(next);
    } else if (event.key === "Enter" && !list.hidden) {
      event.preventDefault();
      choose(list.children[Math.max(cursor, 0)].textContent);
    } else if (["Escape", "Tab"].includes(event.key)) {
      expand(false);
    }
  });
  document.addEventListener("click", event => {
    if (!event.target.closest(".field-model")) expand(false);
  });
  form.addEventListener("submit", () => pending?.abort());
  selectProvider(false);
})();
