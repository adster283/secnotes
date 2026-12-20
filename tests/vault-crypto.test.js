import { describe, expect, it } from "vitest";
import "../assets/js/vault-crypto.js";

const C = globalThis.SecVaultCrypto;

describe("Web Crypto E2EE Vault Cryptography & LWW Merge", () => {
  it("generates a 256-bit Team Sync Key and derives distinct HKDF values", async () => {
    const key = C.generateTeamSyncKey();
    expect(key.startsWith("sn2-rw-")).toBe(true);

    const mat = await C.deriveTeamKeyMaterial(key);
    expect(mat.mode).toBe("rw");
    expect(mat.vaultId).toMatch(/^[a-f0-9]{64}$/);
    expect(mat.writeToken).toMatch(/^[a-f0-9]{64}$/);
    expect(mat.vaultId).not.toBe(mat.writeToken);
    expect(mat.encKey).toBeTruthy();

    // Deterministic re-derivation from same key
    const mat2 = await C.deriveTeamKeyMaterial(key);
    expect(mat2.vaultId).toBe(mat.vaultId);
    expect(mat2.writeToken).toBe(mat.writeToken);
  });

  it("performs AES-256-GCM E2EE round-trip with fresh random 96-bit IV per write", async () => {
    const mat = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const state = {
      v: 1,
      packs: { "soho-routers": { hidden: true, updatedAt: 1700000000000 } },
      vendors: { cisco: { hidden: true, updatedAt: 1700000001000, label: "Cisco" } },
      products: {},
      cves: { "CVE-2025-0001": { hidden: true, updatedAt: 1700000002000, reason: "Patched" } }
    };

    const enc1 = await C.encryptVaultState(state, mat.encKey, mat.vaultId, 1);
    const enc2 = await C.encryptVaultState(state, mat.encKey, mat.vaultId, 1);

    // 12-byte IV -> exactly 16 base64url chars, and fresh random IV each write
    expect(enc1.iv).toHaveLength(16);
    expect(enc2.iv).toHaveLength(16);
    expect(enc1.iv).not.toBe(enc2.iv);
    expect(enc1.ciphertext).not.toBe(enc2.ciphertext);

    const dec1 = await C.decryptVaultState(enc1.iv, enc1.ciphertext, mat.encKey, mat.vaultId, 1);
    expect(dec1).toEqual(state);
  });

  it("exports a Read-Only TV Key that decrypts but carries no writeToken", async () => {
    const rw = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const tvKey = C.exportReadOnlyTvKey(rw);
    expect(tvKey.startsWith("sn2-ro-")).toBe(true);

    const ro = await C.parseSyncKey(tvKey);
    expect(ro.mode).toBe("ro");
    expect(ro.writeToken).toBeNull();
    expect(ro.vaultId).toBe(rw.vaultId);

    const state = { v: 1, packs: { "cms-plugins": { hidden: true, updatedAt: 100 } }, vendors: {}, products: {}, cves: {} };
    const enc = await C.encryptVaultState(state, rw.encKey, rw.vaultId, 2);
    const dec = await C.decryptVaultState(enc.iv, enc.ciphertext, ro.encKey, ro.vaultId, 2);
    expect(dec.packs["cms-plugins"].hidden).toBe(true);
  });

  it("fails decryption on tampered ciphertext, tampered IV, or wrong AAD (version/vaultId)", async () => {
    const rw = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const other = await C.deriveTeamKeyMaterial(C.generateTeamSyncKey());
    const state = { v: 1, packs: { "nas-printers": { hidden: true, updatedAt: 500 } }, vendors: {}, products: {}, cves: {} };
    const enc = await C.encryptVaultState(state, rw.encKey, rw.vaultId, 1);

    // Flip 1 byte in ciphertext
    const ctBytes = C.base64UrlToBytes(enc.ciphertext);
    ctBytes[0] ^= 0xff;
    await expect(C.decryptVaultState(enc.iv, C.bytesToBase64Url(ctBytes), rw.encKey, rw.vaultId, 1)).rejects.toThrow();

    // Flip 1 byte in IV
    const ivBytes = C.base64UrlToBytes(enc.iv);
    ivBytes[0] ^= 0x01;
    await expect(C.decryptVaultState(C.bytesToBase64Url(ivBytes), enc.ciphertext, rw.encKey, rw.vaultId, 1)).rejects.toThrow();

    // Wrong version (AAD mismatch)
    await expect(C.decryptVaultState(enc.iv, enc.ciphertext, rw.encKey, rw.vaultId, 2)).rejects.toThrow();

    // Wrong vaultId (AAD mismatch)
    await expect(C.decryptVaultState(enc.iv, enc.ciphertext, rw.encKey, other.vaultId, 1)).rejects.toThrow();

    // Wrong key
    await expect(C.decryptVaultState(enc.iv, enc.ciphertext, other.encKey, rw.vaultId, 1)).rejects.toThrow();
  });

  it("merges states deterministically using LWW-Element-Set timestamps and tie-breaker", () => {
    const local = {
      v: 1,
      packs: {
        a: { hidden: true, updatedAt: 100 },
        b: { hidden: false, updatedAt: 300 },
        tie: { hidden: false, updatedAt: 500 }
      },
      vendors: { cisco: { hidden: true, updatedAt: 200, label: "Cisco" } },
      products: {},
      cves: {}
    };
    const remote = {
      v: 1,
      packs: {
        a: { hidden: false, updatedAt: 250 },
        b: { hidden: true, updatedAt: 150 },
        tie: { hidden: true, updatedAt: 500 },
        c: { hidden: true, updatedAt: 400 }
      },
      vendors: { oracle: { hidden: true, updatedAt: 220, label: "Oracle" } },
      products: {},
      cves: {}
    };

    const merged = C.mergeVaultStates(local, remote);
    const mergedReverse = C.mergeVaultStates(remote, local);

    expect(merged.packs.a.hidden).toBe(false);   // remote newer (250 > 100)
    expect(merged.packs.b.hidden).toBe(false);   // local newer (300 > 150)
    expect(merged.packs.c.hidden).toBe(true);    // remote only
    expect(merged.packs.tie.hidden).toBe(true);  // deterministic tie-breaker
    expect(merged.vendors.cisco.hidden).toBe(true);
    expect(merged.vendors.oracle.hidden).toBe(true);
    expect(mergedReverse).toEqual(merged);       // commutative
  });
});
