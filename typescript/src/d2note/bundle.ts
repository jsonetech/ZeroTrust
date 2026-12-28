import fs from "node:fs";
import path from "node:path";
import { sha256 } from "@noble/hashes/sha256";
import { bytesEqual, bytesToHex, decodeHex, isZeroKey, verifyEd25519 } from "./crypto.js";
import { verifyBundleTsaTokens } from "./tsa.js";

export const RECEIPT_V12_DOMAIN = new TextEncoder().encode("nexus-acp/receipt/v1.2\0");

export interface ReceiptEnvelope {
  alg: string;
  kid: string;
  payloadSha256: string;
  publicKeyHex: string;
  signatureHex: string;
}

export interface BundleVerification {
  merkleVerified: boolean;
  receiptVerified: boolean;
  tsaStatus: "" | "absent" | "present_unverified" | "verified";
}

const LOWER_HEX_RE = /^[0-9a-f]+$/;
const encoder = new TextEncoder();

export function merkleLeafHash(leaf: Uint8Array): Uint8Array {
  const input = new Uint8Array(1 + leaf.length);
  input[0] = 0x00;
  input.set(leaf, 1);
  return sha256(input);
}

export function merkleNodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  const input = new Uint8Array(1 + left.length + right.length);
  input[0] = 0x01;
  input.set(left, 1);
  input.set(right, 1 + left.length);
  return sha256(input);
}

export function verifyInclusionRfc9162(
  leaf: Uint8Array,
  leafIndex: bigint,
  treeSize: bigint,
  proof: Uint8Array[],
  expectedRoot: Uint8Array
): boolean {
  if (treeSize === 0n || leafIndex < 0n || leafIndex >= treeSize || expectedRoot.length !== 32) {
    return false;
  }
  let fn = leafIndex;
  let sn = treeSize - 1n;
  let r = merkleLeafHash(leaf);
  for (const p of proof) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      r = merkleNodeHash(p, r);
      while (fn !== 0n && (fn & 1n) === 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = merkleNodeHash(r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  return sn === 0n && bytesEqual(r, expectedRoot);
}

export function parseInclusionProof(raw: string): Uint8Array[] {
  const proof: Uint8Array[] = [];
  for (const line of raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.length !== 64 || !LOWER_HEX_RE.test(trimmed)) {
      throw new Error("inclusion-proof.txt contains non-64-char lowercase hex sibling");
    }
    proof.push(decodeHex(trimmed));
  }
  return proof;
}

export function rebuildSignedReceiptLeaf(env: ReceiptEnvelope, receiptCanonical: Uint8Array): Uint8Array {
  const prefix = encoder.encode(
    `{"alg":"${env.alg}","kid":"${env.kid}","payloadSha256":"${env.payloadSha256}","publicKeyHex":"${env.publicKeyHex}","receipt":`
  );
  const suffix = encoder.encode(`,"signatureHex":"${env.signatureHex}"}`);
  const out = new Uint8Array(prefix.length + receiptCanonical.length + suffix.length);
  out.set(prefix, 0);
  out.set(receiptCanonical, prefix.length);
  out.set(suffix, prefix.length + receiptCanonical.length);
  return out;
}

export function isTrustedEd25519Key(pk: Uint8Array, trusted: Uint8Array[]): boolean {
  return pk.length === 32 && trusted.some((k) => bytesEqual(k, pk));
}

export function verifyReceiptEnvelope(
  envRaw: string,
  receiptCanonical: Uint8Array,
  trustedKeys: Uint8Array[]
): ReceiptEnvelope {
  let env: ReceiptEnvelope;
  try {
    env = JSON.parse(envRaw) as ReceiptEnvelope;
  } catch (e) {
    throw new Error(`receipt.envelope.json invalid JSON: ${(e as Error).message}`);
  }
  if (env.alg !== "Ed25519") {
    throw new Error(`receipt.envelope.json alg must be Ed25519, got ${JSON.stringify(env.alg)}`);
  }
  if (typeof env.kid !== "string" || env.kid.length !== 16 || !LOWER_HEX_RE.test(env.kid)) {
    throw new Error("receipt.envelope.json kid must be 16 lowercase hex characters");
  }
  if (typeof env.payloadSha256 !== "string" || env.payloadSha256.length !== 64 || !LOWER_HEX_RE.test(env.payloadSha256)) {
    throw new Error("receipt.envelope.json payloadSha256 must be 64 lowercase hex characters");
  }
  if (typeof env.publicKeyHex !== "string" || env.publicKeyHex.length !== 64 || !LOWER_HEX_RE.test(env.publicKeyHex)) {
    throw new Error("receipt.envelope.json publicKeyHex must be 64 lowercase hex characters");
  }
  if (typeof env.signatureHex !== "string" || env.signatureHex.length !== 128 || !LOWER_HEX_RE.test(env.signatureHex)) {
    throw new Error("receipt.envelope.json signatureHex must be 128 lowercase hex characters");
  }
  const actualHash = bytesToHex(sha256(receiptCanonical));
  if (actualHash !== env.payloadSha256) {
    throw new Error(`receipt.canonical.json hash ${actualHash} differs from envelope payloadSha256 ${env.payloadSha256}`);
  }
  const pubKey = decodeHex(env.publicKeyHex);
  if (pubKey.length !== 32 || isZeroKey(pubKey)) {
    throw new Error("receipt.envelope.json publicKeyHex is invalid or all-zero");
  }
  if (trustedKeys.length === 0) {
    throw new Error("receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)");
  }
  if (!isTrustedEd25519Key(pubKey, trustedKeys)) {
    throw new Error("receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys");
  }
  const expectedKid = bytesToHex(sha256(pubKey).slice(0, 8));
  if (expectedKid !== env.kid) {
    throw new Error(`receipt.envelope.json kid ${env.kid} differs from SHA-256(publicKey)[:8] ${expectedKid}`);
  }
  const sig = decodeHex(env.signatureHex);
  const msg = new Uint8Array(RECEIPT_V12_DOMAIN.length + receiptCanonical.length);
  msg.set(RECEIPT_V12_DOMAIN, 0);
  msg.set(receiptCanonical, RECEIPT_V12_DOMAIN.length);
  if (!verifyEd25519(`receipt:${env.kid}`, sig, msg, pubKey)) {
    throw new Error("receipt Ed25519 signature invalid");
  }
  return env;
}

export function verifyBundleArtifacts(
  bundleDir: string,
  leafIndex: bigint,
  treeSize: bigint,
  root: Uint8Array,
  trustedKeys: Uint8Array[] = []
): { result: BundleVerification; exitCode: number; error?: string } {
  const result: BundleVerification = { merkleVerified: false, receiptVerified: false, tsaStatus: "absent" };
  const exists = (p: string) => fs.existsSync(p) && fs.statSync(p).isFile();

  const envPath = path.join(bundleDir, "receipt.envelope.json");
  const recPath = path.join(bundleDir, "receipt.canonical.json");
  const leafPath = path.join(bundleDir, "receipt.leaf.canonical.json");
  const proofPath = path.join(bundleDir, "inclusion-proof.txt");

  const hasEnv = exists(envPath);
  const hasRec = exists(recPath);
  const hasLeaf = exists(leafPath);
  const hasProof = exists(proofPath);

  let rebuiltLeaf: Uint8Array | undefined;
  if (hasEnv || hasRec) {
    if (!hasEnv || !hasRec) {
      return { result, exitCode: 4, error: "bundle must contain both receipt.envelope.json and receipt.canonical.json" };
    }
    try {
      const envRaw = fs.readFileSync(envPath, "utf-8");
      const recRaw = new Uint8Array(fs.readFileSync(recPath));
      const env = verifyReceiptEnvelope(envRaw, recRaw, trustedKeys);
      rebuiltLeaf = rebuildSignedReceiptLeaf(env, recRaw);
      result.receiptVerified = true;
    } catch (e) {
      const msg = (e as Error).message;
      const code = msg.includes("invalid JSON") || msg.includes("must be ") ? 4 : 10;
      return { result, exitCode: code, error: msg };
    }
  }

  if (hasLeaf || hasProof) {
    if (!hasProof) {
      return { result, exitCode: 4, error: "bundle has receipt.leaf.canonical.json without inclusion-proof.txt" };
    }
    let leafBytes: Uint8Array;
    if (hasLeaf) {
      leafBytes = new Uint8Array(fs.readFileSync(leafPath));
      if (rebuiltLeaf && !bytesEqual(rebuiltLeaf, leafBytes)) {
        return { result, exitCode: 10, error: "rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json" };
      }
    } else if (rebuiltLeaf) {
      leafBytes = rebuiltLeaf;
    } else {
      return { result, exitCode: 4, error: "bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope" };
    }
    let proof: Uint8Array[];
    try {
      proof = parseInclusionProof(fs.readFileSync(proofPath, "utf-8"));
    } catch (e) {
      return { result, exitCode: 4, error: (e as Error).message };
    }
    if (!verifyInclusionRfc9162(leafBytes, leafIndex, treeSize, proof, root)) {
      return { result, exitCode: 10, error: "Merkle inclusion proof verification failed" };
    }
    result.merkleVerified = true;
  }

  const tsaCheck = verifyBundleTsaTokens(bundleDir, root);
  if (tsaCheck.error) {
    return { result, exitCode: tsaCheck.exitCode, error: tsaCheck.error };
  }
  result.tsaStatus = tsaCheck.status;

  return { result, exitCode: 0 };
}
