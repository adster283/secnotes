import { beforeEach, describe, expect, it } from "vitest";
import "../assets/js/vault-crypto.js";
import worker from "../worker/index.js";
import { resetRateLimits, sha256Hex } from "../worker/security.js";
import { VAULT_TTL_SECONDS, resetVaultCoherenceCache } from "../worker/vault.js";
import { createMockKv, installMockCaches } from "./helpers.js";

const C = globalThis.SecVaultCrypto;
const BASE = "https://secnotes.workers.dev";

describe("Zero-Knowledge E2EE Vault API (/api/vault/:id)", () => {
  let kv;
  let env;

  beforeEach(() => {
    resetRateLimits();
    resetVaultCoherenceCache();
    installMockCaches();
    kv = createMockKv();
    env = { SECNOTES_KV: kv };
  });

  it("handles create -> GET -> 304 Not Modified and stores only SHA-256(writeToken) with 90-day TTL", async () => {
    const mat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const state = { v: 1, packs: { "soho-routers": { hidden: true, updatedAt: 1000 } }, vendors: {}, products: {}, cves: {} };
    const enc = await C.encryptVaultState(state, mat.encKey, mat.vaultId, 1);

    // Create v1
    const putRes = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          "X-Vault-Write-Token": mat.writeToken
        },
        body: JSON.stringify({ expectedVersion: 0, iv: enc.iv, ciphertext: enc.ciphertext })
      }),
      env
    );
    expect(putRes.status).toBe(200);
    const putBody = await putRes.json();
    expect(putBody.version).toBe(1);
    expect(putRes.headers.get("ETag")).toBe(`"${putBody.etag}"`);

    // Verify 90-day inactivity TTL & hashed writeToken only
    expect(kv.puts.length).toBe(1);
    expect(kv.puts[0].options.expirationTtl).toBe(VAULT_TTL_SECONDS);
    expect(VAULT_TTL_SECONDS).toBe(90 * 24 * 60 * 60);
    const stored = JSON.parse(kv.puts[0].value);
    expect(stored.writeTokenHash).toBe(await sha256Hex(mat.writeToken));
    expect(kv.puts[0].value).not.toContain(mat.writeToken);

    // GET 200 (must NOT expose writeTokenHash)
    const getRes = await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env);
    expect(getRes.status).toBe(200);
    const getBody = await getRes.json();
    expect(getBody.writeTokenHash).toBeUndefined();
    expect(getBody.version).toBe(1);

    // Conditional GET with If-None-Match -> 304 Not Modified
    const res304 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        headers: { "If-None-Match": `"${putBody.etag}"` }
      }),
      env
    );
    expect(res304.status).toBe(304);
  });

  it("rejects wrong writeToken with 403 on PUT and DELETE", async () => {
    const owner = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const attacker = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const enc = await C.encryptVaultState(C.createEmptyVaultState(), owner.encKey, owner.vaultId, 1);

    await worker.fetch(
      new Request(`${BASE}/api/vault/${owner.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": owner.writeToken },
        body: JSON.stringify({ expectedVersion: 0, iv: enc.iv, ciphertext: enc.ciphertext })
      }),
      env
    );

    const badPut = await worker.fetch(
      new Request(`${BASE}/api/vault/${owner.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": attacker.writeToken },
        body: JSON.stringify({ expectedVersion: 1, iv: enc.iv, ciphertext: enc.ciphertext })
      }),
      env
    );
    expect(badPut.status).toBe(403);

    const badDel = await worker.fetch(
      new Request(`${BASE}/api/vault/${owner.vaultId}`, {
        method: "DELETE",
        headers: { "X-Vault-Write-Token": attacker.writeToken }
      }),
      env
    );
    expect(badDel.status).toBe(403);
  });

  it("rejects oversized vault payloads (>32 KB) with 413", async () => {
    const mat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const huge = "A".repeat(33 * 1024);
    const res = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 0, iv: "AAAAAAAAAAAAAAAA", ciphertext: huge })
      }),
      env
    );
    expect(res.status).toBe(413);
  });

  it("resolves concurrent 409 Conflict via decrypt -> LWW merge -> fresh IV re-encrypt -> retry", async () => {
    const mat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const v1State = {
      v: 1,
      packs: { "soho-routers": { hidden: true, updatedAt: 1000 } },
      vendors: {},
      products: {},
      cves: {}
    };
    const v1Enc = await C.encryptVaultState(v1State, mat.encKey, mat.vaultId, 1);
    const r1 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 0, iv: v1Enc.iv, ciphertext: v1Enc.ciphertext })
      }),
      env
    );
    expect(r1.status).toBe(200);

    // Analyst A adds Cisco (v2)
    const aState = C.mergeVaultStates(v1State, {
      v: 1,
      packs: {},
      vendors: { cisco: { hidden: true, updatedAt: 2000, label: "Cisco" } },
      products: {},
      cves: {}
    });
    const aEnc = await C.encryptVaultState(aState, mat.encKey, mat.vaultId, 2);
    const rA = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 1, iv: aEnc.iv, ciphertext: aEnc.ciphertext })
      }),
      env
    );
    expect(rA.status).toBe(200);

    // Analyst B (stale expectedVersion: 1) adds Oracle -> gets 409 Conflict with v2 blob
    const bLocal = C.mergeVaultStates(v1State, {
      v: 1,
      packs: {},
      vendors: { oracle: { hidden: true, updatedAt: 2500, label: "Oracle" } },
      products: {},
      cves: {}
    });
    const bEncStale = await C.encryptVaultState(bLocal, mat.encKey, mat.vaultId, 2);
    const rB1 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 1, iv: bEncStale.iv, ciphertext: bEncStale.ciphertext })
      }),
      env
    );
    expect(rB1.status).toBe(409);
    const conflict = await rB1.json();
    expect(conflict.version).toBe(2);

    // Decrypt latest blob, LWW merge, re-encrypt with fresh IV, retry as v3
    const remoteV2 = await C.decryptVaultState(conflict.iv, conflict.ciphertext, mat.encKey, mat.vaultId, conflict.version);
    const merged = C.mergeVaultStates(bLocal, remoteV2);
    const v3Enc = await C.encryptVaultState(merged, mat.encKey, mat.vaultId, 3);
    expect(v3Enc.iv).not.toBe(conflict.iv);

    const rB2 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 2, iv: v3Enc.iv, ciphertext: v3Enc.ciphertext })
      }),
      env
    );
    expect(rB2.status).toBe(200);
    expect((await rB2.json()).version).toBe(3);

    // Final decrypt preserves BOTH Cisco and Oracle + original pack
    const finalGet = await (await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env)).json();
    const finalState = await C.decryptVaultState(finalGet.iv, finalGet.ciphertext, mat.encKey, mat.vaultId, 3);
    expect(finalState.packs["soho-routers"].hidden).toBe(true);
    expect(finalState.vendors.cisco.hidden).toBe(true);
    expect(finalState.vendors.oracle.hidden).toBe(true);
  });

  it("supports Rotate Team Key (writes new vault and deletes old vault -> 404)", async () => {
    const oldMat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const newMat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const state = { v: 1, packs: { "dev-packages": { hidden: true, updatedAt: 100 } }, vendors: {}, products: {}, cves: {} };

    const oldEnc = await C.encryptVaultState(state, oldMat.encKey, oldMat.vaultId, 1);
    await worker.fetch(new Request(`${BASE}/api/vault/${oldMat.vaultId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Vault-Write-Token": oldMat.writeToken },
      body: JSON.stringify({ expectedVersion: 0, iv: oldEnc.iv, ciphertext: oldEnc.ciphertext })
    }), env);

    const newEnc = await C.encryptVaultState(state, newMat.encKey, newMat.vaultId, 1);
    const createNew = await worker.fetch(new Request(`${BASE}/api/vault/${newMat.vaultId}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", "X-Vault-Write-Token": newMat.writeToken },
      body: JSON.stringify({ expectedVersion: 0, iv: newEnc.iv, ciphertext: newEnc.ciphertext })
    }), env);
    expect(createNew.status).toBe(200);

    const delOld = await worker.fetch(new Request(`${BASE}/api/vault/${oldMat.vaultId}`, {
      method: "DELETE",
      headers: { "X-Vault-Write-Token": oldMat.writeToken }
    }), env);
    expect(delOld.status).toBe(200);

    const checkOld = await worker.fetch(new Request(`${BASE}/api/vault/${oldMat.vaultId}`), env);
    expect(checkOld.status).toBe(404);
  });

  it("maintains in-isolate coherence against stale KV reads after PUT and DELETE", async () => {
    const mat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const v1 = await C.encryptVaultState(C.createEmptyVaultState(), mat.encKey, mat.vaultId, 1);
    const v2 = await C.encryptVaultState(
      { v: 1, packs: { "soho-routers": { hidden: true, updatedAt: 2000 } }, vendors: {}, products: {}, cves: {} },
      mat.encKey,
      mat.vaultId,
      2
    );

    // Create v1 and snapshot raw v1 value
    const r1 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 0, iv: v1.iv, ciphertext: v1.ciphertext })
      }),
      env
    );
    expect(r1.status).toBe(200);
    const staleV1Raw = await kv.get(`vault:${mat.vaultId}`);

    // Update to v2
    const r2 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 1, iv: v2.iv, ciphertext: v2.ciphertext })
      }),
      env
    );
    expect(r2.status).toBe(200);

    // Simulate Cloudflare KV returning stale v1 on edge read
    await kv.put(`vault:${mat.vaultId}`, staleV1Raw);

    const g = await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env);
    expect(g.status).toBe(200);
    expect((await g.json()).version).toBe(2);

    // DELETE succeeds even when KV still serves stale v1
    const d = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "DELETE",
        headers: { "X-Vault-Write-Token": mat.writeToken }
      }),
      env
    );
    expect(d.status).toBe(200);

    // Simulate KV returning stale v1 after delete -> must still be 404
    await kv.put(`vault:${mat.vaultId}`, staleV1Raw);
    const afterDel = await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env);
    expect(afterDel.status).toBe(404);
  });

  it("refreshes 90-day TTL on GET only once >=7 days old and handles corrupted JSON cleanly on DELETE", async () => {
    const mat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const enc = await C.encryptVaultState(C.createEmptyVaultState(), mat.encKey, mat.vaultId, 1);

    const r1 = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Vault-Write-Token": mat.writeToken },
        body: JSON.stringify({ expectedVersion: 0, iv: enc.iv, ciphertext: enc.ciphertext })
      }),
      env
    );
    expect(r1.status).toBe(200);
    const body1 = await r1.json();
    expect(kv.puts.length).toBe(1);

    // Immediate GET must NOT trigger an extra kv.put
    const gFresh = await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env);
    expect(gFresh.status).toBe(200);
    expect(kv.puts.length).toBe(1);

    // Age record by 8 days
    const stored = JSON.parse(await kv.get(`vault:${mat.vaultId}`));
    stored.updatedAt = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();
    resetVaultCoherenceCache();
    await kv.put(`vault:${mat.vaultId}`, JSON.stringify(stored));
    const putsBeforeAgedGet = kv.puts.length;

    const gAged = await worker.fetch(new Request(`${BASE}/api/vault/${mat.vaultId}`), env);
    expect(gAged.status).toBe(200);
    const agedBody = await gAged.json();
    expect(agedBody.version).toBe(body1.version);
    expect(agedBody.etag).toBe(body1.etag);
    expect(agedBody.lastTouchedAt).toBeUndefined();
    expect(agedBody.writeTokenHash).toBeUndefined();
    expect(kv.puts.length).toBe(putsBeforeAgedGet + 1);
    expect(kv.puts[kv.puts.length - 1].options.expirationTtl).toBe(VAULT_TTL_SECONDS);

    // Corrupted JSON on DELETE returns clean 500
    resetVaultCoherenceCache();
    await kv.put(`vault:${mat.vaultId}`, "{not-json");
    const dBad = await worker.fetch(
      new Request(`${BASE}/api/vault/${mat.vaultId}`, {
        method: "DELETE",
        headers: { "X-Vault-Write-Token": mat.writeToken }
      }),
      env
    );
    expect(dBad.status).toBe(500);
  });
});
