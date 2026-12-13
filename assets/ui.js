"use strict";

const $ = selector => document.querySelector(selector);
const menu = $("#menu");
const dialog = $("#confirm");

function toggleMenu(show) {
  document.body.classList.toggle("menu-open", show);
  menu?.setAttribute("aria-expanded", String(show));
}

menu?.addEventListener("click", () => toggleMenu(!document.body.classList.contains("menu-open")));
$("#veil")?.addEventListener("click", () => toggleMenu(false));
document.addEventListener("keydown", event => {
  if (event.key === "Escape") {
    toggleMenu(false);
    $(".account")?.removeAttribute("open");
  }
});
document.addEventListener("click", event => {
  if (!event.target.closest(".account")) $(".account")?.removeAttribute("open");
  if (event.target.closest(".dismiss")) event.target.closest(".notice").remove();
  const example = event.target.closest("[data-fill]");
  if (example) {
    const question = $("#id_question");
    question.value = example.dataset.fill;
    question.focus();
  }
  if (event.target.closest(".theme")) {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("opsguard.theme", theme); } catch (_) {}
  }
});

document.addEventListener("submit", event => {
  const form = event.target;
  if (form.dataset.confirm && dialog) {
    event.preventDefault();
    $("#confirm-text").textContent = form.dataset.confirm;
    dialog.returnValue = "cancel";
    dialog.addEventListener("close", () => {
      if (dialog.returnValue === "confirm") {
        form.querySelector("button").disabled = true;
        form.submit();
      }
    }, { once: true });
    dialog.showModal();
  } else if (form.hasAttribute("data-lock")) {
    for (const button of form.querySelectorAll("button:not([type=button])")) button.disabled = true;
  }
});

const session = $("#session");
async function refresh() {
  if (!session?.querySelector('[data-busy="1"]')) return;
  if (document.hidden || dialog?.open) return setTimeout(refresh, 1800);
  try {
    const res = await fetch(session.dataset.refresh, {cache: "no-store", signal: AbortSignal.timeout(10000)});
    if (res.redirected || res.status === 404) return location.reload();
    if (!res.ok) throw Error();
    const html = await res.text();
    const fragment = new DOMParser().parseFromString(html, "text/html").querySelector(".session");
    if (!fragment) throw Error();
    const collapsed = [...session.querySelectorAll("details:not([open])")].map(el => el.id);
    for (const element of fragment.querySelectorAll("details")) if (collapsed.includes(element.id)) element.open = false;
    session.replaceChildren(fragment);
    $("#connection").hidden = true;
  } catch (_) { $("#connection").hidden = false; }
  setTimeout(refresh, 1400);
}
if (session) setTimeout(refresh, 1200);
