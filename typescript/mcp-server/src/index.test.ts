// Tests del servidor MCP TypeScript — ZeroTrust D2/C2SP
// 5 vectores negativos obligatorios + caso OK + explain_verdict
// SPDX-License-Identifier: Apache-2.0

import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import * as ed25519 from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import {
  runVerifyD2,
  runVerifyEvidencePack,
  explainVerdict,
} from "./index.js";
import {
  EM_DASH,
  PAYLOAD_TYPE_ED25519,
  PAYLOAD_TYPE_LOG,
  buildCosignatureMessage,
  bytesToHex,
  deriveKeyId,
} from "../../src/d2note/crypto.js";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const VALID_ROOT = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ROOT_B64 = Buffer.from(VALID_ROOT, "hex").toString("base64");
const ORIGIN = "zt-checkpoint-log/v1";

// Par de claves determinista para el caso OK
const PRIV_W1 = sha256(new TextEncoder().encode("test-witness-w1"));
const PRIV_W2 = sha256(new TextEncoder().encode("test-witness-w2"));
const PUB_W1_HEX = bytesToHex(ed25519.getPublicKey(PRIV_W1));
const PUB_W2_HEX = bytesToHex(ed25519.getPublicKey(PRIV_W2));

function canonicalText(origin: string): Uint8Array {
  return new TextEncoder().encode(`${origin}\n3\n${ROOT_B64}\n`);
}

/** Cosignatura Ed25519 real: keyId[4] || ts[8] || sig[64] = 76 bytes. */
function cosigLine(wid: string, priv: Uint8Array, canonical: Uint8Array): string {
  const pub = ed25519.getPublicKey(priv);
  const keyId = deriveKeyId(wid, PAYLOAD_TYPE_ED25519, pub);
  const ts = 1700000000n;
  const msg = buildCosignatureMessage(ts, canonical);
  const sig = ed25519.sign(msg, priv);
  const payload = new Uint8Array(4 + 8 + 64);
  payload.set(keyId, 0);
  let t = ts;
  for (let i = 11; i >= 4; i--) {
    payload[i] = Number(t & 0xffn);
    t >>= 8n;
  }
  payload.set(sig, 12);
  return `${EM_DASH} ${wid} ${Buffer.from(payload).toString("base64")}`;
}

/** Nota D2 válida con dos cosignaturas Ed25519 firmadas de verdad. */
function validNote(origin: string): string {
  const canonical = canonicalText(origin);
  const l1 = cosigLine("w1", PRIV_W1, canonical);
  const l2 = cosigLine("w2", PRIV_W2, canonical);
  return `${origin}\n3\n${ROOT_B64}\n\n${l1}\n${l2}\n`;
}

/** Nota con cosignaturas de 76 bytes de ceros (parseable, nunca verificable). */
function zeroSigNote(origin: string): string {
  const payload64 = Buffer.alloc(76).toString("base64");
  return `${origin}\n3\n${ROOT_B64}\n\n${EM_DASH} w1 ${payload64}\n${EM_DASH} w2 ${payload64}\n`;
}

function makeBundle(dir: string, note: string): void {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "checkpoint.json"), JSON.stringify({ root: VALID_ROOT, tree_size: 3, leaf_index: 0 }));
  fs.writeFileSync(path.join(dir, "root.bin"), Buffer.from(VALID_ROOT, "hex"));
  fs.writeFileSync(path.join(dir, "checkpoint.note"), note);
}

function makeValidManifest(): Record<string, unknown> {
  return {
    schemaVersion: "1.0",
    system: {
      systemId: "test-system",
      version: "1.0",
      name: "Test System",
      role: "provider",
      riskTier: "minimal",
      retentionClass: "six_months",
    },
    retention: {
      systemId: "test-system",
      retentionClass: "six_months",
      minRetainUntilUnix: 2000000000,
    },
    retentionSealReceiptId: "seal-1",
    complianceArticles: ["art.9"],
    envelopes: [],
    testReports: [],
    exportedAtUnix: 1700000000,
  };
}

function sealKidFor(pubKeyHex: string): string {
  return bytesToHex(sha256(Buffer.from(pubKeyHex, "hex")).slice(0, 8));
}

// ---------------------------------------------------------------------------
// verify_d2
// ---------------------------------------------------------------------------

describe("MCP TypeScript — verify_d2", () => {
  it("debe devolver exit 17 sin trusted keys (fail-closed)", () => {
    const dir = path.join(process.cwd(), "test_bundle_no_keys");
    makeBundle(dir, zeroSigNote(ORIGIN));
    const result = runVerifyD2({ bundle_dir: dir, allow_unverified: false });
    expect(result.exit_code).toBe(17);
    expect(result.ok).toBe(false);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("debe devolver exit 17 y status UNVERIFIED con --allow-unverified sin trusted keys", () => {
    const dir = path.join(process.cwd(), "test_bundle_allow_unverified");
    makeBundle(dir, zeroSigNote(ORIGIN));
    const result = runVerifyD2({ bundle_dir: dir, allow_unverified: true });
    expect(result.exit_code).toBe(17);
    expect(result.ok).toBe(false);
    expect(result.status).toBe("UNVERIFIED");
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("debe devolver exit 18 cuando la política declara LogVkey pero falta la firma de log", () => {
    const policyDir = path.join(process.cwd(), "test_policy_logvkey");
    fs.mkdirSync(policyDir, { recursive: true });
    const logKeyId = bytesToHex(deriveKeyId("custom-log/v1", PAYLOAD_TYPE_LOG, ed25519.getPublicKey(PRIV_W1)));
    fs.writeFileSync(
      path.join(policyDir, "policy.json"),
      JSON.stringify({ logs: [{ origin: "custom-log/v1", key_id: logKeyId, public_key: PUB_W1_HEX }] })
    );
    const dir = path.join(process.cwd(), "test_bundle_logvkey");
    makeBundle(dir, zeroSigNote("custom-log/v1"));
    const result = runVerifyD2({ bundle_dir: dir, policy_file: path.join(policyDir, "policy.json") });
    expect(result.exit_code).toBe(18);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(policyDir, { recursive: true, force: true });
  });

  it("caso OK: cosignaturas reales + witness keys → exit 0", () => {
    const keysDir = path.join(process.cwd(), "test_keys_ok");
    fs.mkdirSync(keysDir, { recursive: true });
    fs.writeFileSync(path.join(keysDir, "w1.hex"), PUB_W1_HEX);
    fs.writeFileSync(path.join(keysDir, "w2.hex"), PUB_W2_HEX);
    const dir = path.join(process.cwd(), "test_bundle_ok");
    makeBundle(dir, validNote(ORIGIN));
    const result = runVerifyD2({ bundle_dir: dir, witness_keys_dir: keysDir, allow_unverified: false });
    expect(result.exit_code).toBe(0);
    expect(result.ok).toBe(true);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(keysDir, { recursive: true, force: true });
  });
});

// ---------------------------------------------------------------------------
// verify_evidence_pack
// ---------------------------------------------------------------------------

describe("MCP TypeScript — verify_evidence_pack", () => {
  it("debe devolver exit 10 con sello fabricado (kid no coincide con SHA-256(pubKey)[:8])", () => {
    const packDir = path.join(process.cwd(), "test_pack_fabricated");
    fs.mkdirSync(packDir, { recursive: true });
    fs.writeFileSync(path.join(packDir, "manifest.json"), JSON.stringify(makeValidManifest()));
    fs.writeFileSync(
      path.join(packDir, "retentionSeal.json"),
      JSON.stringify({
        alg: "Ed25519",
        kid: "0000000000000000",
        payloadSha256: "00".repeat(32),
        publicKeyHex: PUB_W1_HEX,
        signatureHex: "00".repeat(64),
      })
    );
    const keysDir = path.join(process.cwd(), "test_keys_fabricated");
    fs.mkdirSync(keysDir, { recursive: true });
    fs.writeFileSync(path.join(keysDir, "w1.hex"), PUB_W1_HEX);
    const result = runVerifyEvidencePack({ pack_dir: packDir, trust_keys_dir: keysDir, allow_unverified: false });
    expect(result.exit_code).toBe(10);
    expect(result.ok).toBe(false);
    fs.rmSync(packDir, { recursive: true, force: true });
    fs.rmSync(keysDir, { recursive: true, force: true });
  });

  it("debe devolver exit 10 con manifiesto alterado (payloadSha256 no coincide)", () => {
    const packDir = path.join(process.cwd(), "test_pack_tampered");
    fs.mkdirSync(packDir, { recursive: true });
    fs.writeFileSync(path.join(packDir, "manifest.json"), JSON.stringify(makeValidManifest()));
    // kid correcto para la clave confiada, pero payloadSha256 de otro contenido
    fs.writeFileSync(
      path.join(packDir, "retentionSeal.json"),
      JSON.stringify({
        alg: "Ed25519",
        kid: sealKidFor(PUB_W1_HEX),
        payloadSha256: bytesToHex(sha256(new TextEncoder().encode("otro manifiesto"))),
        publicKeyHex: PUB_W1_HEX,
        signatureHex: "00".repeat(64),
      })
    );
    const keysDir = path.join(process.cwd(), "test_keys_tampered");
    fs.mkdirSync(keysDir, { recursive: true });
    fs.writeFileSync(path.join(keysDir, "w1.hex"), PUB_W1_HEX);
    const result = runVerifyEvidencePack({ pack_dir: packDir, trust_keys_dir: keysDir, allow_unverified: false });
    expect(result.exit_code).toBe(10);
    expect(result.ok).toBe(false);
    fs.rmSync(packDir, { recursive: true, force: true });
    fs.rmSync(keysDir, { recursive: true, force: true });
  });

  it("debe devolver exit 18 sin claves de confianza (sello presente pero sin trust keys)", () => {
    const packDir = path.join(process.cwd(), "test_pack_no_trust");
    fs.mkdirSync(packDir, { recursive: true });
    fs.writeFileSync(path.join(packDir, "manifest.json"), JSON.stringify(makeValidManifest()));
    fs.writeFileSync(
      path.join(packDir, "retentionSeal.json"),
      JSON.stringify({
        alg: "Ed25519",
        kid: sealKidFor(PUB_W1_HEX),
        payloadSha256: "00".repeat(32),
        publicKeyHex: PUB_W1_HEX,
        signatureHex: "00".repeat(64),
      })
    );
    const result = runVerifyEvidencePack({ pack_dir: packDir, allow_unverified: false });
    expect(result.exit_code).toBe(18);
    expect(result.ok).toBe(false);
    fs.rmSync(packDir, { recursive: true, force: true });
  });
});

// ---------------------------------------------------------------------------
// explain_verdict
// ---------------------------------------------------------------------------

describe("MCP TypeScript — explain_verdict", () => {
  it("explica exit 0", () => {
    const text = explainVerdict({ exit_code: 0 });
    expect(text).toContain("OK");
  });
  it("explica exit 17", () => {
    const text = explainVerdict({ exit_code: 17 });
    expect(text).toContain("17");
  });
  it("explica exit 18", () => {
    const text = explainVerdict({ exit_code: 18 });
    expect(text).toContain("18");
  });
  it("explica exit 10", () => {
    const text = explainVerdict({ exit_code: 10 });
    expect(text).toContain("10");
  });
  it("explica status UNVERIFIED", () => {
    const text = explainVerdict({ status: "UNVERIFIED" });
    expect(text).toContain("UNVERIFIED");
  });
});
