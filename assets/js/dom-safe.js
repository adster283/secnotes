/**
 * secnotes-2.0 Safe DOM Builder (window.SecDOM)
 *
 * Strict XSS hardening:
 *   - ZERO innerHTML / outerHTML / insertAdjacentHTML / document.write.
 *   - Uses only createElement, textContent, createTextNode, setAttribute.
 *   - Enforces URL protocol allowlisting (https:, http:, mailto:, relative / #).
 */
(function (root) {
  "use strict";

  const SAFE_PROTOCOLS = new Set(["https:", "http:", "mailto:"]);

  function safeUrl(raw, fallback = "#") {
    const s = String(raw || "").trim();
    if (!s) return fallback;
    if (s.startsWith("/") && !s.startsWith("//")) return s;
    if (s.startsWith("#") || s.startsWith("?")) return s;
    try {
      const base = root.location && root.location.origin ? root.location.origin : "https://localhost";
      const u = new URL(s, base);
      if (SAFE_PROTOCOLS.has(u.protocol)) return u.toString();
    } catch (_) {
      return fallback;
    }
    return fallback;
  }

  function clear(node) {
    if (!node) return node;
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  function appendChild(parent, child) {
    if (child == null || child === false) return;
    if (Array.isArray(child)) {
      for (let i = 0; i < child.length; i++) appendChild(parent, child[i]);
      return;
    }
    if (typeof child === "object" && child.nodeType) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs && typeof attrs === "object") {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === "class" || k === "className") {
          node.className = String(v);
        } else if (k === "style" && typeof v === "object") {
          for (const [sk, sv] of Object.entries(v)) {
            if (sv != null) node.style[sk] = String(sv);
          }
        } else if (k === "style" && typeof v === "string") {
          node.setAttribute("style", v);
        } else if (k === "dataset" && typeof v === "object") {
          for (const [dk, dv] of Object.entries(v)) {
            if (dv != null) node.dataset[dk] = String(dv);
          }
        } else if (k === "href" || k === "src") {
          node.setAttribute(k, safeUrl(v));
        } else if (k === "checked" || k === "disabled" || k === "selected" || k === "readOnly" || k === "required") {
          node[k] = Boolean(v);
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else if (v === true) {
          node.setAttribute(k, "");
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (let i = 0; i < children.length; i++) {
      appendChild(node, children[i]);
    }
    return node;
  }

  function replace(container, ...children) {
    if (!container) return container;
    clear(container);
    const frag = document.createDocumentFragment();
    for (let i = 0; i < children.length; i++) appendChild(frag, children[i]);
    container.appendChild(frag);
    return container;
  }

  function text(str) {
    return document.createTextNode(String(str == null ? "" : str));
  }

  /**
   * Safe KQL syntax highlighter returning a DocumentFragment of <span>/text nodes.
   * Zero innerHTML — safe against arbitrary untrusted CVE/IOC strings.
   */
  const KQL_TABLES = new Set([
    "DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "DeviceRegistryEvents",
    "DeviceImageLoadEvents", "DeviceLogonEvents", "DeviceEvents", "DeviceInfo",
    "DeviceTvmSoftwareInventory", "DeviceTvmSoftwareVulnerabilities", "DeviceNetworkInfo",
    "AlertInfo", "AlertEvidence", "EmailEvents", "EmailUrlInfo", "EmailAttachmentInfo",
    "EmailPostDeliveryEvents", "IdentityLogonEvents", "IdentityDirectoryEvents",
    "IdentityQueryEvents", "CloudAppEvents", "AADSignInEventsBeta", "AADSpnSignInEventsBeta",
    "SigninLogs", "AuditLogs", "CommonSecurityLog", "SecurityEvent", "SecurityAlert",
    "SecurityIncident", "AzureActivity", "OfficeActivity", "BehaviorEntities"
  ]);

  const KQL_KEYWORDS = new Set([
    "let", "where", "extend", "summarize", "project", "project-away", "project-rename",
    "project-keep", "distinct", "order", "sort", "by", "desc", "asc", "top", "take", "limit",
    "join", "kind", "inner", "leftouter", "leftsemi", "leftanti", "union", "on", "and", "or",
    "not", "in", "has", "has_any", "has_all", "contains", "startswith", "endswith", "matches",
    "regex", "parse", "mv-expand", "tostring", "tolower", "toupper", "strcat", "strcat_array",
    "make_set", "make_list", "count", "dcount", "min", "max", "arg_max", "arg_min", "iff", "iif",
    "case", "dynamic", "pack_array", "array_concat", "array_length", "parse_json", "nullif",
    "ago", "datetime", "bin", "now", "isempty", "isnotempty", "isnull", "substring",
    "isnotnull", "materialize", "pack", "extract", "split", "coalesce"
  ]);

  function highlightKqlNodes(kql) {
    const frag = document.createDocumentFragment();
    const lines = String(kql || "").split("\n");
    for (let li = 0; li < lines.length; li++) {
      if (li > 0) frag.appendChild(document.createTextNode("\n"));
      const line = lines[li];
      const commentIdx = findKqlCommentIndex(line);
      const codePart = commentIdx >= 0 ? line.slice(0, commentIdx) : line;
      const commentPart = commentIdx >= 0 ? line.slice(commentIdx) : "";

      const tokenRe = /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b[A-Za-z_][A-Za-z0-9_-]*\b|\b\d+(?:\.\d+)?[dhms]?\b|\|)/g;
      let last = 0;
      let m;
      while ((m = tokenRe.exec(codePart)) !== null) {
        if (m.index > last) frag.appendChild(document.createTextNode(codePart.slice(last, m.index)));
        const tok = m[0];
        if (tok === "|") {
          frag.appendChild(el("span", { class: "kql-pipe" }, tok));
        } else if (tok.startsWith('"') || tok.startsWith("'")) {
          frag.appendChild(el("span", { class: "kql-str" }, tok));
        } else if (KQL_TABLES.has(tok)) {
          frag.appendChild(el("span", { class: "kql-tbl" }, tok));
        } else if (KQL_KEYWORDS.has(tok.toLowerCase())) {
          frag.appendChild(el("span", { class: "kql-kw" }, tok));
        } else if (/^\d/.test(tok)) {
          frag.appendChild(el("span", { class: "kql-num" }, tok));
        } else {
          frag.appendChild(document.createTextNode(tok));
        }
        last = tokenRe.lastIndex;
      }
      if (last < codePart.length) frag.appendChild(document.createTextNode(codePart.slice(last)));
      if (commentPart) frag.appendChild(el("span", { class: "kql-cmt" }, commentPart));
    }
    return frag;
  }

  function findKqlCommentIndex(line) {
    let inDouble = false;
    let inSingle = false;
    for (let i = 0; i < line.length - 1; i++) {
      const ch = line[i];
      if (ch === "\\" && (inDouble || inSingle)) { i++; continue; }
      if (ch === '"' && !inSingle) inDouble = !inDouble;
      else if (ch === "'" && !inDouble) inSingle = !inSingle;
      else if (ch === "/" && line[i + 1] === "/" && !inDouble && !inSingle) return i;
    }
    return -1;
  }

  /**
   * Safe regex match highlighter for Tool: Regex & KQL Pattern Tester.
   */
  function highlightMatchesNodes(sourceText, ranges) {
    const frag = document.createDocumentFragment();
    const s = String(sourceText || "");
    if (!ranges || !ranges.length) {
      frag.appendChild(document.createTextNode(s));
      return frag;
    }
    let pos = 0;
    for (let i = 0; i < ranges.length; i++) {
      const r = ranges[i];
      if (r.start > pos) frag.appendChild(document.createTextNode(s.slice(pos, r.start)));
      frag.appendChild(el("mark", { class: "rx-hit", title: `Match #${i + 1}` }, s.slice(r.start, r.end)));
      pos = r.end;
    }
    if (pos < s.length) frag.appendChild(document.createTextNode(s.slice(pos)));
    return frag;
  }

  root.SecDOM = {
    el,
    text,
    clear,
    replace,
    safeUrl,
    highlightKqlNodes,
    highlightMatchesNodes
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
