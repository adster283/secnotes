/**
 * Self-hosted Mermaid diagram initializer (zero CDN, strict CSP script-src 'self').
 * Expects assets/js/vendor/mermaid.min.js to be loaded immediately prior.
 */
(function () {
  "use strict";

  const blocks = Array.from(document.querySelectorAll(".mermaid"));
  if (!blocks.length) return;
  blocks.forEach((el) => el.setAttribute("data-source", el.textContent));

  const renderDiagrams = async (theme) => {
    const m = window.mermaid;
    if (!m || typeof m.initialize !== "function") return;
    try {
      m.initialize({
        startOnLoad: false,
        theme: theme === "light" ? "default" : "dark",
        securityLevel: "strict"
      });
      for (const el of blocks) {
        el.removeAttribute("data-processed");
        el.textContent = el.getAttribute("data-source") || "";
      }
      await m.run({ nodes: blocks });
    } catch (_) {}
  };

  renderDiagrams(document.documentElement.getAttribute("data-theme") || "dark");
  window.addEventListener("secnotes:themechange", (e) => {
    renderDiagrams(e && e.detail ? e.detail.theme : "dark");
  });
})();
