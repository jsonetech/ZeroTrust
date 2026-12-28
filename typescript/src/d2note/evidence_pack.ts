// SPDX-License-Identifier: Apache-2.0
/**
 * Offline validator for NexusZT Auditor Evidence Pack manifests (schemaVersion "1.0").
 */

import fs from "node:fs";
import path from "node:path";
import { verifyEd25519, decodeHex, bytesToHex, isZeroKey, bytesEqual } from "./crypto.js";
import { sha256 } from "@noble/hashes/sha256";
import { RECEIPT_V12_DOMAIN } from "./bundle.js";
import { EXIT_OK, EXIT_CRYPTO, EXIT_POLICY, EXIT_FORMAT } from "./verify.js";

const LOWER_HEX_RE = /^[0-9a-f]+$/;
const encoder = new TextEncoder();

export const VALID_RISK_TIERS = new Set([
  "prohibited",
  "high_risk_annex_i",
  "high_risk_annex_iii",
  "limited_art50",
  "minimal",
]);

export const VALID_ROLES = new Set([
  "provider",
  "deployer",
  "component_vendor",
  "rebrander_art25",
]);

export const VALID_RETENTION_CLASSES = new Set([
  "six_months",
  "six_years",
  "ten_years",
]);

export interface EvidencePackVerdict {
  ok: boolean;
  systemId: string;
  systemVersion: string;
  retentionClass: string;
  complianceCount: number;
  envelopeCount: number;
  testReportCount: number;
  outOfEnvelopeCount: number;
  retentionSealReceiptId: string;
  warnings: string[];
  errors: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Accepts either a raw EvidencePackManifest JSON string/Buffer or the
 * gateway's `{ "manifest": { ... }, "retentionSeal": { ... } }` envelope.
 */
export function parseEvidencePack(raw: string | Buffer): Record<string, unknown> {
  const text = typeof raw === "string" ? raw : raw.toString("utf8");
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new Error(`invalid evidence pack JSON: ${(err as Error).message}`);
  }
  if (!isPlainObject(data)) {
    throw new Error("evidence pack JSON must be an object");
  }
  if (isPlainObject(data.manifest)) {
    data = data.manifest;
  }
  const obj = data as Record<string, unknown>;
  if (typeof obj.schemaVersion !== "string" || obj.schemaVersion.length === 0) {
    throw new Error("missing schemaVersion");
  }
  return obj;
}

/**
 * Validates EvidencePackManifest invariants fail-closed.
 */
export function verifyEvidencePack(manifest: Record<string, unknown>): EvidencePackVerdict {
  const errors: string[] = [];
  const warnings: string[] = [];

  const system = isPlainObject(manifest.system) ? manifest.system : {};
  const retention = isPlainObject(manifest.retention) ? manifest.retention : {};
  const envelopes = Array.isArray(manifest.envelopes) ? manifest.envelopes : [];
  const reports = Array.isArray(manifest.testReports) ? manifest.testReports : [];
  const articles = Array.isArray(manifest.complianceArticles) ? manifest.complianceArticles : [];
  const sealId = typeof manifest.retentionSealReceiptId === "string" ? manifest.retentionSealReceiptId : "";
  const exportedAt = typeof manifest.exportedAtUnix === "number" && Number.isFinite(manifest.exportedAtUnix)
    ? Math.trunc(manifest.exportedAtUnix)
    : 0;

  if (manifest.schemaVersion !== "1.0") {
    errors.push(`unsupported schemaVersion ${JSON.stringify(manifest.schemaVersion)} (expected "1.0")`);
  }

  const sysId = typeof system.systemId === "string" ? system.systemId : "";
  const sysVersion = typeof system.version === "string" ? system.version : "";
  const sysName = typeof system.name === "string" ? system.name : "";
  const role = typeof system.role === "string" ? system.role : "";
  const riskTier = typeof system.riskTier === "string" ? system.riskTier : "";
  const sysRetention = typeof system.retentionClass === "string" ? system.retentionClass : "";

  if (!sysId.trim()) errors.push("missing system.systemId");
  if (!sysVersion.trim()) errors.push("missing system.version");
  if (!sysName.trim()) errors.push("missing system.name");
  if (!VALID_ROLES.has(role)) errors.push(`invalid system.role ${JSON.stringify(role)}`);
  if (!VALID_RISK_TIERS.has(riskTier)) errors.push(`invalid system.riskTier ${JSON.stringify(riskTier)}`);
  if (!VALID_RETENTION_CLASSES.has(sysRetention)) {
    errors.push(`invalid system.retentionClass ${JSON.stringify(sysRetention)}`);
  }

  if (isPlainObject(system.assessment6_3)) {
    const exemption = typeof system.assessment6_3.exemption === "string" ? system.assessment6_3.exemption : "none";
    if (system.assessment6_3.performsProfiling === true && exemption !== "" && exemption !== "none") {
      errors.push("profiling excludes Art. 6(3) exemption");
    }
  }
  if (riskTier === "prohibited" && system.blockedDeploy !== true) {
    errors.push("prohibited system must set blockedDeploy=true");
  }

  const retSysId = typeof retention.systemId === "string" ? retention.systemId : "";
  const retClass = typeof retention.retentionClass === "string" ? retention.retentionClass : "";
  const minRetain = typeof retention.minRetainUntilUnix === "number" && Number.isFinite(retention.minRetainUntilUnix)
    ? Math.trunc(retention.minRetainUntilUnix)
    : 0;
  if (retSysId !== sysId) errors.push("retention.systemId does not match system.systemId");
  if (!VALID_RETENTION_CLASSES.has(retClass)) {
    errors.push(`invalid retention.retentionClass ${JSON.stringify(retClass)}`);
  }
  if (minRetain < exportedAt) errors.push("retention.minRetainUntilUnix precedes exportedAtUnix");
  if (!sealId.trim()) errors.push("missing retentionSealReceiptId");

  if (articles.length === 0) {
    errors.push("missing complianceArticles");
  } else {
    const seen = new Set<string>();
    for (const art of articles) {
      const s = typeof art === "string" ? art : "";
      if (!s.trim()) {
        errors.push("empty entry in complianceArticles");
      } else if (seen.has(s)) {
        errors.push(`duplicate entry ${JSON.stringify(s)} in complianceArticles`);
      }
      seen.add(s);
    }
  }

  const envIds = new Set<string>();
  for (const env of envelopes) {
    if (!isPlainObject(env)) {
      errors.push("invalid change envelope entry");
      continue;
    }
    const payload = isPlainObject(env.payload) ? env.payload : {};
    const eid = typeof payload.envelopeId === "string" ? payload.envelopeId : "";
    const rid = typeof env.receiptId === "string" ? env.receiptId : "";
    if (!eid || !rid) {
      errors.push("change envelope missing receiptId or envelopeId");
      continue;
    }
    if (payload.systemId !== sysId) {
      errors.push(`envelope ${JSON.stringify(eid)} belongs to different systemId`);
    }
    envIds.add(eid);
  }

  let outOfEnvelopeCount = 0;
  for (const rep of reports) {
    if (!isPlainObject(rep)) {
      errors.push("invalid test report entry");
      continue;
    }
    const payload = isPlainObject(rep.payload) ? rep.payload : {};
    const sid = typeof payload.suiteId === "string" ? payload.suiteId : "";
    const rid = typeof rep.receiptId === "string" ? rep.receiptId : "";
    if (!sid || !rid) {
      errors.push("test report missing receiptId or suiteId");
      continue;
    }
    if (payload.systemId !== sysId) {
      errors.push(`test report ${JSON.stringify(sid)} belongs to different systemId`);
    }
    const envRef = typeof payload.envelopeId === "string" ? payload.envelopeId : "";
    if (envRef && !envIds.has(envRef)) {
      warnings.push(`test report ${JSON.stringify(sid)} references unknown envelopeId ${JSON.stringify(envRef)}`);
    }
    if (payload.withinEnvelope === false) {
      outOfEnvelopeCount += 1;
      warnings.push(`test report ${JSON.stringify(sid)} breached change envelope`);
    }
  }

  return {
    ok: errors.length === 0,
    systemId: sysId,
    systemVersion: sysVersion,
    retentionClass: retClass,
    complianceCount: articles.length,
    envelopeCount: envelopes.length,
    testReportCount: reports.length,
    outOfEnvelopeCount,
    retentionSealReceiptId: sealId,
    warnings,
    errors,
  };
}

export interface EvidencePackSeal {
  alg: string;
  kid: string;
  payloadSha256: string;
  publicKeyHex: string;
  signatureHex: string;
}

export function parseSeal(raw: string | Buffer): EvidencePackSeal {
  const text = typeof raw === "string" ? raw : raw.toString("utf8");
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("invalid retention seal JSON");
  }
  if (!isPlainObject(data)) throw new Error("retention seal must be an object");
  const s = data as Record<string, unknown>;
  if (s.alg !== "Ed25519") throw new Error("retention seal alg must be Ed25519");
  if (typeof s.kid !== "string" || s.kid.length !== 16 || !LOWER_HEX_RE.test(s.kid)) {
    throw new Error("retention seal kid must be 16 lowercase hex");
  }
  if (typeof s.payloadSha256 !== "string" || s.payloadSha256.length !== 64 || !LOWER_HEX_RE.test(s.payloadSha256)) {
    throw new Error("retention seal payloadSha256 must be 64 lowercase hex");
  }
  if (typeof s.publicKeyHex !== "string" || s.publicKeyHex.length !== 64 || !LOWER_HEX_RE.test(s.publicKeyHex)) {
    throw new Error("retention seal publicKeyHex must be 64 lowercase hex");
  }
  if (typeof s.signatureHex !== "string" || s.signatureHex.length !== 128 || !LOWER_HEX_RE.test(s.signatureHex)) {
    throw new Error("retention seal signatureHex must be 128 lowercase hex");
  }
  return s as unknown as EvidencePackSeal;
}

export function verifyRetentionSeal(seal: EvidencePackSeal, manifestCanon: Uint8Array, trustedKeys: Uint8Array[]): void {
  if (trustedKeys.length === 0) throw new Error("retention seal cannot be verified: no trust keys provided (--trust-keys)");
  const pubKey = decodeHex(seal.publicKeyHex);
  if (pubKey.length !== 32 || isZeroKey(pubKey)) throw new Error("retention seal publicKeyHex is invalid or all-zero");
  if (!trustedKeys.some((k) => bytesEqual(k, pubKey))) throw new Error("retention seal publicKeyHex is not trusted by --trust-keys or --policy receipt_keys");
  const expectedKid = bytesToHex(sha256(pubKey).slice(0, 8));
  if (expectedKid !== seal.kid) throw new Error(`retention seal kid ${seal.kid} differs from SHA-256(publicKey)[:8] ${expectedKid}`);
  const actualHash = bytesToHex(sha256(manifestCanon));
  if (actualHash !== seal.payloadSha256) throw new Error(`retention seal payloadSha256 differs from SHA-256(manifest) ${actualHash}`);
  const sig = decodeHex(seal.signatureHex);
  const msg = new Uint8Array(RECEIPT_V12_DOMAIN.length + manifestCanon.length);
  msg.set(RECEIPT_V12_DOMAIN, 0);
  msg.set(manifestCanon, RECEIPT_V12_DOMAIN.length);
  if (!verifyEd25519(`retention:${seal.kid}`, sig, msg, pubKey)) throw new Error("retention seal signature invalid");
}

export interface StrictEvidencePackVerdict {
  ok: boolean;
  status: "OK" | "UNVERIFIED" | "FAIL";
  exit_code: number;
  systemId: string;
  systemVersion: string;
  retentionClass: string;
  complianceCount: number;
  envelopeCount: number;
  testReportCount: number;
  outOfEnvelopeCount: number;
  retentionSealReceiptId: string;
  warnings: string[];
  errors: string[];
}

export function verifyEvidencePackStrict(
  manifest: Record<string, unknown>,
  seal: EvidencePackSeal | undefined,
  manifestCanon: Uint8Array,
  trustedKeys: Uint8Array[],
  allowUnverified: boolean
): StrictEvidencePackVerdict {
  const pack = verifyEvidencePack(manifest);
  const { ok: packOk, ...packRest } = pack;
  const errors = [...pack.errors];
  const warnings = [...pack.warnings];

  let sealError: Error | undefined;
  if (seal) {
    try {
      verifyRetentionSeal(seal, manifestCanon, trustedKeys);
    } catch (e) {
      sealError = e as Error;
    }
  } else {
    sealError = new Error("missing retentionSeal.json");
  }

  const allOk = packOk && errors.length === 0 && !sealError;

  if (sealError) {
    errors.push(sealError.message);
    const code =
      sealError.message.includes("no trust keys") ||
      sealError.message.includes("not trusted") ||
      sealError.message.includes("missing retentionSeal")
        ? EXIT_POLICY
        : EXIT_CRYPTO;
    if (allowUnverified) {
      return { ...packRest, ok: false, status: "UNVERIFIED", exit_code: code, errors, warnings };
    }
    return { ...packRest, ok: false, status: "FAIL", exit_code: code, errors, warnings };
  }

  return {
    ...packRest,
    ok: allOk,
    status: "OK",
    exit_code: allOk ? EXIT_OK : EXIT_FORMAT,
    errors,
    warnings,
  };
}
