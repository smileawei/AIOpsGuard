try {
  const selection = localStorage.getItem("opsguard.theme");
  document.documentElement.dataset.theme = selection || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
} catch (_) { document.documentElement.dataset.theme = "light"; }
