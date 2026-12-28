import fs from "node:fs";
import path from "node:path";
import {
  PAYLOAD_TYPE_LOG,
  bytesToHex,
  decodeHex,
  decodePublicKey32,
  decodeWitnessPublicKey,
  deriveKeyId,
  isZeroKey,
  keyIdEqual,
} from "./crypto.js";

export class PolicyFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyFormatError";
  }
}

export interface LogVkey {
  origin: string;
  keyId: Uint8Array;
  publicKey: Uint8Array;
}

export interface WitnessPolicy {
  name: string;
  operator: string;
  publicKey: Uint8Array;
}

export class Policy {
  logVkeys: LogVkey[] = [];
  witnesses: WitnessPolicy[] = [];
  receiptKeys: Uint8Array[] = [];

  trustedReceiptKeys(): Uint8Array[] {
    const out: Uint8Array[] = [];
    const seen = new Set<string>();
    const add = (pk: Uint8Array): void => {
      if (pk.length !== 32 || isZeroKey(pk)) return;
      const hex = bytesToHex(pk);
      if (seen.has(hex)) return;
      seen.add(hex);
      out.push(pk);
    };
    for (const k of this.receiptKeys) add(k);
    for (const lg of this.logVkeys) add(lg.publicKey);
    for (const w of this.witnesses) add(w.publicKey);
    return out;
  }

  logVkeyForOrigin(origin: string): LogVkey | undefined {
    return this.logVkeys.find((l) => l.origin === origin);
  }

  operatorForWitness(wid: string): string {
    return this.witnesses.find((w) => w.name === wid)?.operator ?? "";
  }

  witnessPublicKey(wid: string): Uint8Array | undefined {
    return this.witnesses.find((w) => w.name === wid)?.publicKey;
  }
}

interface PolicyJSON {
  policy_version?: number;
  logs?: Array<{ origin: string; key_id: string; public_key: string }>;
  witnesses?: Array<{ name: string; operator: string; vkey: string }>;
  receipt_keys?: string[];
}

export function parsePolicyJSON(raw: string): Policy {
  let pj: PolicyJSON;
  try {
    pj = JSON.parse(raw) as PolicyJSON;
  } catch (e) {
    throw new PolicyFormatError(`invalid policy JSON: ${(e as Error).message}`);
  }
  const p = new Policy();
  const seenLogs = new Set<string>();
  for (const lg of pj.logs ?? []) {
    if (!lg.origin) throw new PolicyFormatError("log origin must not be empty");
    if (seenLogs.has(lg.origin)) throw new PolicyFormatError(`duplicate log origin: ${lg.origin}`);
    seenLogs.add(lg.origin);
    let pk: Uint8Array;
    let keyId: Uint8Array;
    try {
      pk = decodePublicKey32(lg.public_key);
      keyId = decodeHex(lg.key_id);
    } catch (e) {
      throw new PolicyFormatError(`log ${lg.origin}: ${(e as Error).message}`);
    }
    if (isZeroKey(pk)) throw new PolicyFormatError(`log public_key for ${lg.origin} must not be all zeros`);
    if (keyId.length !== 4) {
      throw new PolicyFormatError(`log key_id for ${lg.origin} must be 4 hex bytes`);
    }
    if (!keyIdEqual(keyId, deriveKeyId(lg.origin, PAYLOAD_TYPE_LOG, pk))) {
      throw new PolicyFormatError(`log key_id for ${lg.origin} does not match public_key`);
    }
    p.logVkeys.push({ origin: lg.origin, keyId, publicKey: pk });
  }
  const seenNames = new Set<string>();
  const seenKeys = new Set<string>();
  for (const w of pj.witnesses ?? []) {
    if (!w.name) throw new PolicyFormatError("witness name must not be empty");
    if (seenNames.has(w.name)) throw new PolicyFormatError(`duplicate witness name: ${w.name}`);
    seenNames.add(w.name);
    let pk: Uint8Array;
    try {
      pk = decodeWitnessPublicKey(w.vkey);
    } catch (e) {
      throw new PolicyFormatError(`witness ${w.name}: ${(e as Error).message}`);
    }
    if (isZeroKey(pk)) throw new PolicyFormatError(`witness vkey for ${w.name} must not be all zeros`);
    const pkHex = bytesToHex(pk);
    if (seenKeys.has(pkHex)) throw new PolicyFormatError(`duplicate witness public key for ${w.name}`);
    seenKeys.add(pkHex);
    p.witnesses.push({ name: w.name, operator: w.operator, publicKey: pk });
  }
  for (const raw of pj.receipt_keys ?? []) {
    let pk: Uint8Array;
    try {
      pk = decodePublicKey32(raw);
    } catch (e) {
      throw new PolicyFormatError(`invalid receipt_keys entry: ${(e as Error).message}`);
    }
    if (isZeroKey(pk)) throw new PolicyFormatError("invalid receipt_keys entry: zero key");
    p.receiptKeys.push(pk);
  }
  return p;
}

export function loadPolicy(filePath: string): Policy {
  return parsePolicyJSON(fs.readFileSync(filePath, "utf-8"));
}

export function readWitnessKeysDir(dir: string): Map<string, Uint8Array> {
  const keys = new Map<string, Uint8Array>();
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".hex")) continue;
    const wid = entry.name.slice(0, -4);
    try {
      const content = fs
        .readFileSync(path.join(dir, entry.name), "utf-8")
        .replace(/\r\n/g, "")
        .replace(/\r/g, "")
        .replace(/\n/g, "")
        .trim();
      keys.set(wid, decodeWitnessPublicKey(content));
    } catch {
      // ignore invalid key files
    }
  }
  return keys;
}

export function mergeWitnessKeys(policy: Policy | undefined, keys: Map<string, Uint8Array>): Policy | undefined {
  if (keys.size === 0) return policy;
  const merged = new Policy();
  if (policy) {
    merged.logVkeys.push(...policy.logVkeys);
    merged.witnesses.push(...policy.witnesses);
    merged.receiptKeys.push(...policy.receiptKeys);
  }
  const existing = new Set(merged.witnesses.map((w) => w.name));
  for (const [wid, pk] of keys.entries()) {
    if (existing.has(wid)) continue;
    merged.witnesses.push({ name: wid, operator: wid, publicKey: pk });
  }
  return merged;
}
