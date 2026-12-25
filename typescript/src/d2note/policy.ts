import fs from "node:fs";
import path from "node:path";
import {
  decodeHex,
  decodePublicKey32,
  decodeWitnessPublicKey,
} from "./crypto.js";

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
}

export function parsePolicyJSON(raw: string): Policy {
  const pj = JSON.parse(raw) as PolicyJSON;
  const p = new Policy();
  for (const lg of pj.logs ?? []) {
    const pk = decodePublicKey32(lg.public_key);
    const keyId = decodeHex(lg.key_id);
    if (keyId.length !== 4) {
      throw new Error(`log key_id for ${lg.origin} must be 4 hex bytes`);
    }
    p.logVkeys.push({ origin: lg.origin, keyId, publicKey: pk });
  }
  for (const w of pj.witnesses ?? []) {
    const pk = decodeWitnessPublicKey(w.vkey);
    p.witnesses.push({ name: w.name, operator: w.operator, publicKey: pk });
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
  }
  const existing = new Set(merged.witnesses.map((w) => w.name));
  for (const [wid, pk] of keys.entries()) {
    if (existing.has(wid)) continue;
    merged.witnesses.push({ name: wid, operator: wid, publicKey: pk });
  }
  return merged;
}
