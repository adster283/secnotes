import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../worker/index.js";
import { assertAllowedUpstreamUrl, resetRateLimits, safeFetch } from "../worker/security.js";
import { createMockKv, installMockCaches } from "./helpers.js";

const ORIGIN = "https://radar.acme-soc.example";

describe("Security Hardening, SSRF/Redirect Blocking & Shared Cache", () => {
  let kv;
  let edge;
  let env;
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    resetRateLimits();
    edge = installMockCaches();
    kv = createMockKv();
    env = {
      SECNOTES_KV: kv,
      VIRUSTOTAL_API_KEY: "vt-super-secret-key",
      ABUSEIPDB_API_KEY: "abuse-super-secret-key",
      OTX_API_KEY: "otx-super-secret-key"
    };
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
    vi.restoreAllMocks();
  });

  it("sets strict security headers and dynamic same-origin CORS with zero hardcoded domains", async () => {
    const res = await worker.fetch(
      new Request(`${ORIGIN}/api/health`, { headers: { Origin: ORIGIN } }),
      env
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("X-Frame-Options")).toBe("DENY");
    expect(res.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(res.headers.get("Strict-Transport-Security")).toContain("max-age=");

    const body = await res.json();
    expect(body.origin).toBe(ORIGIN);
    expect(JSON.stringify(body)).not.toContain("vt-super-secret-key");

    // Cross-origin attacker rejected
    const bad = await worker.fetch(
      new Request(`${ORIGIN}/api/health`, { headers: { Origin: "https://evil.attacker" } }),
      env
    );
    expect(bad.status).toBe(403);
  });

  it("rejects SSRF hosts, private IPs, CRLF, path traversal, and invalid inputs", async () => {
    expect(() => assertAllowedUpstreamUrl("http://www.virustotal.com/api/v3/ip_addresses/1.1.1.1")).toThrow();
    expect(() => assertAllowedUpstreamUrl("https://evil.example/steal")).toThrow();
    expect(() => assertAllowedUpstreamUrl("https://169.254.169.254/latest/meta-data/")).toThrow();
    expect(() => assertAllowedUpstreamUrl("https://user:pass@www.virustotal.com/api/v3")).toThrow();
    expect(() => assertAllowedUpstreamUrl("https://www.virustotal.com:8443/api/v3")).toThrow();

    // Private IPs return private:true with zero external fetches
    const fetchSpy = vi.fn();
    globalThis.fetch = fetchSpy;
    for (const priv of ["127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254"]) {
      const res = await worker.fetch(new Request(`${ORIGIN}/api/intel?q=${encodeURIComponent(priv)}`), env);
      expect(res.status).toBe(200);
      const data = await res.json();
      expect(data.private).toBe(true);
    }
    expect(fetchSpy).not.toHaveBeenCalled();

    // Invalid CVE / domain / CRLF / traversal
    expect((await worker.fetch(new Request(`${ORIGIN}/api/cve?id=../../etc/passwd`), env)).status).toBe(400);
    expect((await worker.fetch(new Request(`${ORIGIN}/api/cve-iocs?cve=NOT-A-CVE`), env)).status).toBe(400);
    expect((await worker.fetch(new Request(`${ORIGIN}/api/certs?domain=localhost`), env)).status).toBe(400);
    expect((await worker.fetch(new Request(`${ORIGIN}/api/certs?domain=127.0.0.1`), env)).status).toBe(400);
    expect((await worker.fetch(new Request(`${ORIGIN}/api/certs?domain=internal.local`), env)).status).toBe(400);
    expect((await worker.fetch(new Request(`${ORIGIN}/api/intel?q=${encodeURIComponent("evil.com\r\nX-Injected: 1")}`), env)).status).toBe(400);
  });

  it("forces redirect: 'manual' on authenticated calls and never leaks API keys or raw error bodies", async () => {
    const seen = [];
    globalThis.fetch = vi.fn(async (url, opts) => {
      seen.push({ url: String(url), redirect: opts?.redirect, headers: opts?.headers });
      if (String(url).includes("virustotal.com")) {
        return new Response("SECRET_INTERNAL_TRACEBACK_DO_NOT_ECHO", {
          status: 302,
          headers: { Location: "https://evil.attacker/capture-api-key", "X-Upstream-Secret": "leak-me" }
        });
      }
      if (String(url).includes("abuseipdb.com")) {
        return new Response("RAW_UPSTREAM_500_STACK_TRACE", { status: 500 });
      }
      return new Response(JSON.stringify({}), { status: 404, headers: { "Content-Type": "application/json" } });
    });

    const direct = await safeFetch(
      "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8",
      { headers: { "x-apikey": "vt-super-secret-key" } },
      { authenticated: true, allowRedirects: true } // authenticated MUST override allowRedirects
    );
    expect(direct.ok).toBe(false);
    expect(direct.error).toBe("redirect_blocked");

    const res = await worker.fetch(new Request(`${ORIGIN}/api/intel?q=8.8.8.8`), env);
    expect(res.status).toBe(200);
    const text = await res.text();

    // Every authenticated upstream call used redirect: "manual"
    const vtCalls = seen.filter((s) => s.url.includes("virustotal.com") || s.url.includes("abuseipdb.com") || s.url.includes("otx.alienvault.com"));
    expect(vtCalls.length).toBeGreaterThanOrEqual(3);
    for (const c of vtCalls) expect(c.redirect).toBe("manual");

    // Redirect target never contacted, secrets & raw upstream error text never echoed
    expect(seen.some((s) => s.url.includes("evil.attacker"))).toBe(false);
    expect(text).not.toContain("SECRET_INTERNAL_TRACEBACK_DO_NOT_ECHO");
    expect(text).not.toContain("RAW_UPSTREAM_500_STACK_TRACE");
    expect(text).not.toContain("vt-super-secret-key");
    expect(text).not.toContain("abuse-super-secret-key");
    expect(text).not.toContain("leak-me");
  });

  it("shares L1 edge cache and L2 KV fallback across analysts and rate-limits ?fresh=1", async () => {
    let vtCount = 0;
    globalThis.fetch = vi.fn(async (url) => {
      const u = String(url);
      if (u.includes("virustotal.com")) {
        vtCount += 1;
        return new Response(
          JSON.stringify({
            data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 50, undetected: 20 } } }
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({}), { status: 404, headers: { "Content-Type": "application/json" } });
    });

    // Analyst 1: MISS -> 1 VT call
    const r1 = await worker.fetch(new Request(`${ORIGIN}/api/intel?q=1.1.1.1`), env);
    expect(r1.status).toBe(200);
    expect(r1.headers.get("X-SecNotes-Cache")).toBe("MISS");
    expect(vtCount).toBe(1);

    // Analyst 2: L1 edge HIT -> still 1 VT call
    const r2 = await worker.fetch(new Request(`${ORIGIN}/api/intel?q=1.1.1.1`), env);
    expect(r2.headers.get("X-SecNotes-Cache")).toBe("HIT");
    expect(r2.headers.get("X-SecNotes-Cache-Layer")).toBe("edge");
    expect(vtCount).toBe(1);

    // Clear L1 edge cache -> Analyst 3 hits L2 KV fallback -> still 1 VT call!
    edge.clear();
    const r3 = await worker.fetch(new Request(`${ORIGIN}/api/intel?q=1.1.1.1`), env);
    expect(r3.headers.get("X-SecNotes-Cache")).toBe("HIT");
    expect(r3.headers.get("X-SecNotes-Cache-Layer")).toBe("kv");
    expect(vtCount).toBe(1);

    // ?fresh=1 bypasses cache and enforces 6/min rate limit
    let lastStatus = 200;
    for (let i = 0; i < 8; i++) {
      const rf = await worker.fetch(
        new Request(`${ORIGIN}/api/intel?q=1.1.1.1&fresh=1`, { headers: { "CF-Connecting-IP": "198.51.100.10" } }),
        env
      );
      lastStatus = rf.status;
    }
    expect(lastStatus).toBe(429);
  });
});
