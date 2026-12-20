import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../worker/index.js";
import { fetchConditionalFeed, isCisaMetaRollup } from "../worker/radar-cron.js";
import { resetRateLimits } from "../worker/security.js";
import { createMockKv, installMockCaches } from "./helpers.js";

describe("Staggered 30-Min Radar Cron, Conditional GET & Dynamic /api/rss", () => {
  let kv;
  let env;
  const origFetch = globalThis.fetch;

  beforeEach(() => {
    resetRateLimits();
    installMockCaches();
    kv = createMockKv();
    env = {
      SECNOTES_KV: kv,
      OTX_API_KEY: "should-never-be-called-by-cron",
      ABUSECH_AUTH_KEY: "should-never-be-called-by-cron"
    };
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
    vi.restoreAllMocks();
  });

  it("uses KV-persisted ETag / If-None-Match conditional GET and preserves items on 304", async () => {
    const rssXml = `<?xml version="1.0"?><rss version="2.0"><channel>
      <item><title>Cisco Advisory CVE-2026-1234</title><link>https://sec.cloudapps.cisco.com/advisory/1</link><pubDate>Sat, 19 Dec 2026 22:00:00 GMT</pubDate><description>CVSS 9.8 critical issue</description></item>
    </channel></rss>`;

    let seenIfNoneMatch = "";
    globalThis.fetch = vi.fn(async (_url, opts) => {
      seenIfNoneMatch = opts?.headers?.["If-None-Match"] || "";
      if (seenIfNoneMatch === '"etag-v1"') {
        return new Response(null, { status: 304 });
      }
      return new Response(rssXml, { status: 200, headers: { ETag: '"etag-v1"', "Content-Type": "application/xml" } });
    });

    const first = await fetchConditionalFeed("cisco", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", env);
    expect(first.status).toBe("updated");
    expect(first.items.length).toBe(1);

    const second = await fetchConditionalFeed("cisco", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", env);
    expect(seenIfNoneMatch).toBe('"etag-v1"');
    expect(second.status).toBe("not_modified");
    expect(second.items.length).toBe(1);
    expect(second.items[0].title).toBe("Cisco Advisory CVE-2026-1234");
  });

  it("runs staggered cron batches with ZERO background IOC enrichment and serves dynamic /api/radar.json & /api/rss", async () => {
    const calledUrls = [];
    globalThis.fetch = vi.fn(async (url) => {
      const u = String(url);
      calledUrls.push(u);
      if (u.includes("known_exploited_vulnerabilities.json")) {
        return new Response(
          JSON.stringify({
            catalogVersion: "2026.12.19",
            dateReleased: "2026-12-19T22:00:00Z",
            vulnerabilities: [
              {
                cveID: "CVE-2026-9999",
                vendorProject: "Cisco",
                product: "IOS XE",
                vulnerabilityName: "Critical RCE",
                shortDescription: "Actively exploited Cisco IOS XE flaw.",
                dateAdded: "2026-12-19",
                dueDate: "2027-01-02",
                knownRansomwareCampaignUse: "Known"
              },
              {
                cveID: "CVE-2026-8888",
                vendorProject: "Tenda",
                product: "AC15 Router",
                vulnerabilityName: "SOHO Buffer Overflow",
                shortDescription: "Buffer overflow in Tenda AC15.",
                dateAdded: "2026-12-19",
                dueDate: "2027-01-02"
              }
            ]
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (u.includes("api.github.com/advisories")) {
        return new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (u.includes("api.first.org/data/v1/epss")) {
        return new Response(
          JSON.stringify({ data: [{ cve: "CVE-2026-9999", epss: "0.75" }] }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } });
    });

    // Run Batch A ("0,30 * * * *")
    await worker.scheduled({ cron: "0,30 * * * *" }, env, null);

    // Confirm ZERO background IOC enrichment calls occurred
    expect(calledUrls.some((u) => /otx\.alienvault\.com|threatfox|virustotal|abuseipdb|malwarebazaar/.test(u))).toBe(false);

    // Dynamic /api/radar.json works
    const radarRes = await worker.fetch(new Request("https://my-soc.workers.dev/api/radar.json"), env);
    expect(radarRes.status).toBe(200);
    const snap = await radarRes.json();
    expect(snap.kev.vulnerabilities.length).toBe(2);
    expect(snap.kev.vulnerabilities.find((v) => v.cveID === "CVE-2026-9999")?.epssPct).toBe("75.0%");

    // /api/rss derives <link> dynamically for both *.workers.dev and custom domain, and applies silence rules
    const silenceB64 = Buffer.from(JSON.stringify({ p: ["soho-routers"], v: [], pr: [], c: [] })).toString("base64url");
    const rssWorkers = await worker.fetch(new Request(`https://my-soc.workers.dev/api/rss?silence=${silenceB64}`), env);
    const xml1 = await rssWorkers.text();
    expect(rssWorkers.headers.get("Content-Type")).toContain("application/rss+xml");
    expect(xml1).toContain("<link>https://my-soc.workers.dev/</link>");
    expect(xml1).toContain("CVE-2026-9999");
    expect(xml1).not.toContain("CVE-2026-8888"); // Tenda silenced by soho-routers pack

    const rssCustom = await worker.fetch(new Request("https://radar.acme.com/api/rss"), env);
    const xml2 = await rssCustom.text();
    expect(xml2).toContain("<link>https://radar.acme.com/</link>");
    expect(xml2).toContain("CVE-2026-8888");
  });

  it("extracts NVD CPE & GHSA org/ecosystem tags, filters CISA meta-rollups, and supports granular/untagged RSS filtering", async () => {
    expect(isCisaMetaRollup("cisa-adv", "CISA Releases Ten Industrial Control Systems Advisories")).toBe(true);
    expect(isCisaMetaRollup("cisa-adv", "CISA Adds One Known Exploited Vulnerability to Catalog")).toBe(true);
    expect(isCisaMetaRollup("cisa-adv", "ICSA-26-010-01: Siemens SIMATIC S7-1500")).toBe(false);
    expect(isCisaMetaRollup("cisa-adv", "AA26-015A: Active Exploitation of CVE-2026-1111")).toBe(false);

    globalThis.fetch = vi.fn(async (url) => {
      const u = String(url);
      if (u.includes("known_exploited_vulnerabilities.json")) {
        return new Response(JSON.stringify({ catalogVersion: "1", dateReleased: "2026-12-20T00:00:00Z", vulnerabilities: [] }), { status: 200 });
      }
      if (u.includes("services.nvd.nist.gov")) {
        return new Response(JSON.stringify({
          vulnerabilities: [
            {
              cve: {
                id: "CVE-2026-5001",
                published: "2026-12-20T00:00:00.000",
                sourceIdentifier: "psirt@cisco.com",
                descriptions: [{ lang: "en", value: "Unspecified remote issue." }],
                metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } }] },
                configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:paloaltonetworks:pan-os:10.2:*:*:*:*:*:*:*" }] }] }]
              }
            }
          ]
        }), { status: 200 });
      }
      if (u.includes("api.github.com/advisories")) {
        return new Response(JSON.stringify([
          {
            cve_id: "CVE-2026-5002",
            ghsa_id: "GHSA-xxxx-yyyy-zzzz",
            summary: "Critical RCE in acme-widget",
            published_at: "2026-12-20T00:00:00Z",
            html_url: "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
            source_code_location: "https://github.com/acmecorp/acme-widget",
            cvss: { score: 9.8, vector_string: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
            vulnerabilities: [{ package: { ecosystem: "npm", name: "acme-widget" } }]
          }
        ]), { status: 200 });
      }
      if (u.includes("cisa.gov/cybersecurity-advisories/all.xml")) {
        return new Response(`<?xml version="1.0"?><rss version="2.0"><channel>
          <item><title>CISA Releases Ten Industrial Control Systems Advisories</title><link>https://www.cisa.gov/news-events/alerts/rollup</link><pubDate>Sun, 20 Dec 2026 00:00:00 GMT</pubDate></item>
          <item><title>ICSA-26-010-01: Siemens SIMATIC S7-1500</title><link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-010-01</link><pubDate>Sun, 20 Dec 2026 00:00:00 GMT</pubDate></item>
        </channel></rss>`, { status: 200 });
      }
      if (u.includes("ubuntu.com/security/notices/rss.xml")) {
        return new Response(`<?xml version="1.0"?><rss version="2.0"><channel>
          <item><title>USN-9999-1: Ubuntu OpenSSL update</title><link>https://ubuntu.com/security/notices/USN-9999-1</link><pubDate>Sun, 20 Dec 2026 00:00:00 GMT</pubDate></item>
        </channel></rss>`, { status: 200 });
      }
      if (u.includes("access.redhat.com/security/data/metrics/rhsa.rss")) {
        return new Response(`<?xml version="1.0"?><rss version="2.0"><channel>
          <item><title>RHSA-2026:9999: Red Hat OpenSSL update</title><link>https://access.redhat.com/errata/RHSA-2026:9999</link><pubDate>Sun, 20 Dec 2026 00:00:00 GMT</pubDate></item>
        </channel></rss>`, { status: 200 });
      }
      return new Response("{}", { status: 404 });
    });

    await worker.scheduled({ cron: "0,30 * * * *" }, env, null);
    await worker.scheduled({ cron: "5,35 * * * *" }, env, null);

    const snap = await (await worker.fetch(new Request("https://secnotes.example/api/radar.json"), env)).json();
    const nvdItem = snap.criticalCves.cves.find((c) => c.cveID === "CVE-2026-5001");
    expect(nvdItem?.vendor).toBe("Palo Alto Networks");
    expect(nvdItem?.product).toBe("Pan-os");

    const ghsaItem = snap.criticalCves.cves.find((c) => c.cveID === "CVE-2026-5002");
    expect(ghsaItem?.vendor).toBe("Acmecorp");
    expect(ghsaItem?.product).toBe("acme-widget");

    const cisaAdv = snap.advisories.filter((a) => a.advisorySource === "CISA ADV");
    expect(cisaAdv.length).toBe(1);
    expect(cisaAdv[0].title).toContain("ICSA-26-010-01");
    expect(cisaAdv[0].vendor).toBe("Siemens");

    // Granular Linux filter: silence Ubuntu while keeping Red Hat!
    const silenceUbuntu = Buffer.from(JSON.stringify({ p: ["linux-distros:ubuntu"], v: [], pr: [], c: [] })).toString("base64url");
    const rssXml = await (await worker.fetch(new Request(`https://secnotes.example/api/rss?silence=${silenceUbuntu}`), env)).text();
    expect(rssXml).not.toContain("USN-9999-1");
    expect(rssXml).toContain("RHSA-2026:9999");

    // Untagged filter: add an untagged item into snapshot and confirm untagged hides only it
    snap.items.push({ kind: "cve", id: "CVE-2026-0000", source: "NVD", vendor: "", product: "", title: "Mystery CVE", summary: "No vendor", cvssScore: 9.8, publishedAt: "2026-12-20T00:00:00.000Z", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-0000" });
    await kv.put("radar:snapshot", JSON.stringify(snap));
    const silenceUntagged = Buffer.from(JSON.stringify({ p: ["untagged"], v: [], pr: [], c: [] })).toString("base64url");
    const rssUntagged = await (await worker.fetch(new Request(`https://secnotes.example/api/rss?silence=${silenceUntagged}`), env)).text();
    expect(rssUntagged).not.toContain("CVE-2026-0000");
    expect(rssUntagged).toContain("CVE-2026-5001");
  });

  it("distinguishes HPE Networking vs HPE Servers, extracts Red Hat RHSA products, and fills products consistently", async () => {
    const { classifyRadarItem, extractVendorProduct } = await import("../worker/classify.js");

    // HPE Networking vs HPE Servers
    const hpeNet = classifyRadarItem({
      vendor: "HPE",
      title: "HPESBNW04999: HPE Aruba Networking ClearPass Policy Manager Multiple Vulnerabilities",
      summary: "Remote code execution affects ClearPass."
    });
    expect(hpeNet.vendor).toBe("HPE Networking");
    expect(hpeNet.product).toBe("Aruba ClearPass");
    expect(hpeNet.infraTier).toBe("net");

    const hpeSrv = classifyRadarItem({
      vendor: "HPE",
      title: "HPESBHF04998: HPE ProLiant Gen11 Server iLO 6 Security Bulletin",
      summary: "Firmware vulnerability in ProLiant servers."
    });
    expect(hpeSrv.vendor).toBe("HPE Servers");
    expect(hpeSrv.product).toBe("ProLiant / iLO");

    // Red Hat RHSA product/version extraction (title used even when summary is present!)
    const rhPhp = classifyRadarItem({
      vendor: "Red Hat",
      title: "RHSA-2026:1234: Important: php:8.2 security update",
      summary: "An update for the php:8.2 module is now available for Red Hat Enterprise Linux 9."
    });
    expect(rhPhp.vendor).toBe("Red Hat");
    expect(rhPhp.product).toBe("PHP 8.2");

    // Known vendor without product still gets product filled consistently
    const ciscoFill = classifyRadarItem({
      vendor: "Cisco",
      product: "",
      title: "Cisco Catalyst Center Remote Code Execution Vulnerability",
      summary: "Multiple vulnerabilities in Cisco Catalyst Center."
    });
    expect(ciscoFill.vendor).toBe("Cisco");
    expect(ciscoFill.product).toBe("Catalyst Center");

    // Version token stripped in fallback candidate (ZITADEL 4.2.0 -> ZITADEL)
    const zitadel = extractVendorProduct({
      text: "A vulnerability in ZITADEL 4.2.0 allows privilege escalation."
    });
    expect(zitadel.vendor).toBe("ZITADEL");

    // LinkPi takes precedence over generic PHP mention
    const linkpi = classifyRadarItem({
      title: "CVE-2026-155911 LinkPi ENC1 PHP CGI command injection",
      summary: "Vulnerability in LinkPi ENC1 web interface using PHP."
    });
    expect(linkpi.vendor).toBe("LinkPi");
    expect(linkpi.product).toBe("ENC Encoder");

    // Independent RSS silencing for HPE Networking vs HPE Servers
    await kv.put("radar:snapshot", JSON.stringify({
      schemaVersion: 2,
      generatedAt: "2026-12-20T00:00:00.000Z",
      kev: { vulnerabilities: [] },
      criticalCves: { count: 0, cves: [] },
      advisories: [],
      items: [
        { kind: "vendor", id: "HPE-NET-1", source: "HPE", vendor: "HPE Networking", product: "Aruba ClearPass", title: "HPE Aruba ClearPass Update", publishedAt: "2026-12-20T00:00:00.000Z", url: "https://support.hpe.com/1" },
        { kind: "vendor", id: "HPE-SRV-1", source: "HPE", vendor: "HPE Servers", product: "ProLiant / iLO", title: "HPE ProLiant iLO Update", publishedAt: "2026-12-20T00:00:00.000Z", url: "https://support.hpe.com/2" }
      ]
    }));
    const silenceHpeNet = Buffer.from(JSON.stringify({ p: [], v: ["HPE Networking"], pr: [], c: [] })).toString("base64url");
    const rss = await (await worker.fetch(new Request(`https://secnotes.example/api/rss?silence=${silenceHpeNet}`), env)).text();
    expect(rss).not.toContain("HPE-NET-1");
    expect(rss).toContain("HPE-SRV-1");
  });
});
