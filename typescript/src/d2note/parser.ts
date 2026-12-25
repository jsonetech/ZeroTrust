import {
  EM_DASH,
  MLDSA44_SIG_SIZE,
  PAYLOAD_TYPE_ED25519,
  PAYLOAD_TYPE_LOG,
  PAYLOAD_TYPE_MLDSA44,
  classifyPayload,
  decodeBase64Strict,
  deriveKeyId,
  validateWitnessId,
  verifyEd25519,
  verifyMlDsa44,
} from "./crypto.js";
import type { Policy } from "./policy.js";

export interface LogSignature {
  witnessId: string;
  keyId: Uint8Array;
  signature: Uint8Array;
}

export interface Cosignature {
  witnessId: string;
  type: number;
  keyId?: Uint8Array;
  timestamp?: Uint8Array;
  signature: Uint8Array;
  payload: Uint8Array;
  verified: boolean;
}

export class CheckpointNote {
  origin = "";
  treeSize = 0n;
  root: Uint8Array = new Uint8Array(0);
  canonicalText: Uint8Array = new Uint8Array(0);
  logSignature?: LogSignature;
  logSignatureVerified = false;
  cosignatures: Cosignature[] = [];
  isLegacy = false;
  operatorsDistinctCount = 0;

  distinctCosignatures(): number {
    if (this.operatorsDistinctCount > 0) return this.operatorsDistinctCount;
    return new Set(this.cosignatures.map((c) => c.witnessId)).size;
  }

  verifiedCosignatures(): number {
    const seen = new Set<string>();
    for (const c of this.cosignatures) {
      if ((c.type === PAYLOAD_TYPE_ED25519 || c.type === PAYLOAD_TYPE_MLDSA44) && c.verified) {
        seen.add(c.witnessId);
      }
    }
    return seen.size;
  }
}

export function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
}

export function splitNoteLines(text: string): string[] {
  const normalized = normalizeLineEndings(text);
  const lines = normalized.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

export function parseNoteD2(text: string): CheckpointNote {
  const lines = splitNoteLines(text);
  if (lines.length < 3) {
    throw new Error("checkpoint.note is truncated");
  }

  const note = new CheckpointNote();
  const [origin, treeSizeStr, rootB64] = lines;

  if (origin.startsWith("nexus-zt.tlog/v1/")) {
    note.isLegacy = true;
    note.origin = origin;
    return note;
  }
  note.origin = origin;

  if (treeSizeStr.length === 0) {
    throw new Error("checkpoint.note tree_size is empty");
  }
  if (!/^[0-9]+$/.test(treeSizeStr)) {
    throw new Error("checkpoint.note tree_size is not a decimal u64");
  }
  if (treeSizeStr.length > 1 && treeSizeStr.startsWith("0")) {
    throw new Error("checkpoint.note tree_size has leading zeros");
  }
  const treeSize = BigInt(treeSizeStr);
  if (treeSize > 0xffffffffffffffffn) {
    throw new Error("checkpoint.note tree_size overflows u64");
  }
  note.treeSize = treeSize;

  let rootBytes: Uint8Array;
  try {
    rootBytes = decodeBase64Strict(rootB64);
  } catch (e) {
    throw new Error(`checkpoint.note root_b64 is not valid base64: ${(e as Error).message}`);
  }
  if (rootBytes.length !== 32) {
    throw new Error("checkpoint.note root_b64 does not decode to 32 bytes");
  }
  note.root = rootBytes;
  note.canonicalText = new TextEncoder().encode(`${origin}\n${treeSizeStr}\n${rootB64}\n`);

  return note;
}

export function processSignatures(note: CheckpointNote, sigLines: string[], policy?: Policy): void {
  if (sigLines.length === 0) return;

  if (sigLines[0].trim() !== "") {
    throw new Error("checkpoint.note requires a blank line before the signature lines");
  }

  const seenWitnesses = new Set<string>();
  const seenOperators = new Set<string>();
  const enc = new TextEncoder();

  for (let i = 1; i < sigLines.length; i++) {
    const line = sigLines[i];
    if (line === "") {
      throw new Error("blank line inside signature section");
    }
    if (!line.startsWith(`${EM_DASH} `)) {
      throw new Error(`invalid D2 signature line '${line}'`);
    }

    const rest = line.slice(2);
    const spaceIdx = rest.indexOf(" ");
    if (spaceIdx < 0) {
      throw new Error(`invalid D2 signature line '${line}'`);
    }
    const wid = rest.slice(0, spaceIdx);
    const b64 = rest.slice(spaceIdx + 1);

    try {
      validateWitnessId(wid);
    } catch {
      throw new Error(`invalid D2 signature line '${line}'`);
    }

    let payload: Uint8Array;
    try {
      payload = decodeBase64Strict(b64);
    } catch (e) {
      throw new Error(`signature payload of ${wid} is not base64: ${(e as Error).message}`);
    }

    let typ: number;
    try {
      typ = classifyPayload(payload);
    } catch {
      throw new Error(`invalid D2 signature line '${line}'`);
    }

    if (typ === PAYLOAD_TYPE_LOG) {
      if (wid !== note.origin) {
        throw new Error("log signature witness_id does not match origin");
      }
      if (seenWitnesses.has(wid)) continue;
      seenWitnesses.add(wid);

      const sig = payload.slice(4, 68);
      if (policy) {
        const logVkey = policy.logVkeyForOrigin(note.origin);
        if (!logVkey) {
          throw new Error(`log signature required but no log key declared in policy for origin ${note.origin}`);
        }
        if (!verifyEd25519(wid, sig, note.canonicalText, logVkey.publicKey)) {
          throw new Error(`log signature invalid for origin ${note.origin}`);
        }
        note.logSignatureVerified = true;
      }

      const keyId = deriveKeyId(wid, PAYLOAD_TYPE_LOG, enc.encode(note.origin));
      note.logSignature = { witnessId: wid, keyId, signature: sig };
      note.cosignatures.push({
        witnessId: wid,
        type: PAYLOAD_TYPE_LOG,
        keyId,
        signature: sig,
        payload,
        verified: false,
      });
    } else if (typ === PAYLOAD_TYPE_ED25519) {
      if (seenWitnesses.has(wid)) continue;
      seenWitnesses.add(wid);

      if (policy) {
        const op = policy.operatorForWitness(wid);
        if (op) seenOperators.add(op);
      }

      let verified = false;
      const pubKey = policy?.witnessPublicKey(wid);
      if (pubKey) {
        verified = verifyEd25519(wid, payload, note.canonicalText, pubKey);
      }
      note.cosignatures.push({
        witnessId: wid,
        type: PAYLOAD_TYPE_ED25519,
        signature: payload,
        payload,
        verified,
      });
    } else if (typ === PAYLOAD_TYPE_MLDSA44) {
      if (seenWitnesses.has(wid)) continue;
      seenWitnesses.add(wid);

      if (policy) {
        const op = policy.operatorForWitness(wid);
        if (op) seenOperators.add(op);
      }

      const sig = payload.slice(12, 12 + MLDSA44_SIG_SIZE);
      let verified = false;
      const pubKey = policy?.witnessPublicKey(wid);
      if (pubKey) {
        verified = verifyMlDsa44(wid, sig, note.canonicalText, pubKey);
      }
      note.cosignatures.push({
        witnessId: wid,
        type: PAYLOAD_TYPE_MLDSA44,
        keyId: payload.slice(0, 4),
        timestamp: payload.slice(4, 12),
        signature: sig,
        payload,
        verified,
      });
    }
  }

  note.operatorsDistinctCount =
    policy && seenOperators.size > 0 ? seenOperators.size : seenWitnesses.size;
}
