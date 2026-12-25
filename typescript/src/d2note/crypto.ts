import { sha256 } from "@noble/hashes/sha256";
import { sha512 } from "@noble/hashes/sha512";
import * as ed25519 from "@noble/ed25519";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa";

// Enable synchronous Ed25519 operations in @noble/ed25519 v2.
ed25519.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed25519.etc.concatBytes(...m));

export const EM_DASH = "\u2014";
export const ED25519_PUBKEY_SIZE = 32;
export const ED25519_SIG_SIZE = 64;
export const ED25519_COSIG_PAYLOAD_SIZE = 4 + 8 + ED25519_SIG_SIZE; // 76
export const LOG_SIG_PAYLOAD_SIZE = 68;
export const MLDSA44_PUBKEY_SIZE = 1312;
export const MLDSA44_SIG_SIZE = 2420;
export const MLDSA44_PAYLOAD_SIZE = 4 + 8 + MLDSA44_SIG_SIZE; // 2432
export const COSIGNATURE_DOMAIN = "cosignature/v1";

export const PAYLOAD_TYPE_LOG = 0x01;
export const PAYLOAD_TYPE_ED25519 = 0x04;
export const PAYLOAD_TYPE_MLDSA44 = 0x06;

const encoder = new TextEncoder();

export function deriveKeyId(name: string, typ: number, publicKey: Uint8Array): Uint8Array {
  const nameBytes = encoder.encode(name);
  const input = new Uint8Array(nameBytes.length + 2 + publicKey.length);
  input.set(nameBytes, 0);
  input[nameBytes.length] = 0x0a;
  input[nameBytes.length + 1] = typ & 0xff;
  input.set(publicKey, nameBytes.length + 2);
  return sha256(input).slice(0, 4);
}

export function keyIdEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 4 || b.length !== 4) return false;
  let diff = 0;
  for (let i = 0; i < 4; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function isZeroKey(pub: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < pub.length; i++) acc |= pub[i];
  return acc === 0;
}

export function buildCosignatureMessage(timestamp: bigint, canonicalText: Uint8Array): Uint8Array {
  const prefix = encoder.encode(`${COSIGNATURE_DOMAIN}\ntime ${timestamp.toString()}\n`);
  const out = new Uint8Array(prefix.length + canonicalText.length);
  out.set(prefix, 0);
  out.set(canonicalText, prefix.length);
  return out;
}

export function readUint64BE(bytes: Uint8Array, offset: number): bigint {
  let val = 0n;
  for (let i = 0; i < 8; i++) {
    val = (val << 8n) | BigInt(bytes[offset + i]);
  }
  return val;
}

export function decodeBase64Strict(b64: string): Uint8Array {
  if (b64.length === 0 || b64.includes("\n") || b64.includes("\r") || /\s/.test(b64)) {
    throw new Error("invalid base64: empty or contains whitespace");
  }
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
    throw new Error("invalid base64: bad characters or padding");
  }
  const buf = Buffer.from(b64, "base64");
  const canonical = buf.toString("base64");
  if (canonical !== b64) {
    throw new Error("invalid base64: non-canonical padding");
  }
  return new Uint8Array(buf);
}

export function decodeHex(hexStr: string): Uint8Array {
  if (hexStr.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hexStr)) {
    throw new Error("invalid hex string");
  }
  return new Uint8Array(Buffer.from(hexStr, "hex"));
}

export function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function decodePublicKey32(val: string): Uint8Array {
  try {
    const b = decodeHex(val);
    if (b.length === ED25519_PUBKEY_SIZE) return b;
  } catch {
    // try base64 next
  }
  try {
    const b = decodeBase64Strict(val);
    if (b.length === ED25519_PUBKEY_SIZE) return b;
  } catch {
    // fall through
  }
  throw new Error("public key must be 32 bytes in hex or base64 C2SP");
}

export function decodeWitnessPublicKey(val: string): Uint8Array {
  try {
    const b = decodeHex(val);
    if (b.length === ED25519_PUBKEY_SIZE || b.length === MLDSA44_PUBKEY_SIZE) return b;
  } catch {
    // try base64 next
  }
  try {
    const b = decodeBase64Strict(val);
    if (b.length === ED25519_PUBKEY_SIZE || b.length === MLDSA44_PUBKEY_SIZE) return b;
  } catch {
    // fall through
  }
  throw new Error("witness public key must be Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes) in hex or base64");
}

export function classifyPayload(payload: Uint8Array): number {
  switch (payload.length) {
    case LOG_SIG_PAYLOAD_SIZE:
      return PAYLOAD_TYPE_LOG;
    case ED25519_COSIG_PAYLOAD_SIZE:
      return PAYLOAD_TYPE_ED25519;
    case MLDSA44_PAYLOAD_SIZE:
      return PAYLOAD_TYPE_MLDSA44;
    default:
      throw new Error(`payload length not supported: ${payload.length}`);
  }
}

export function validateWitnessId(wid: string): void {
  if (wid.length === 0) {
    throw new Error("witness_id empty");
  }
  if (/\s/.test(wid)) {
    throw new Error("witness_id contains whitespace");
  }
}

export function verifyEd25519(
  witnessId: string,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array
): boolean {
  if (publicKey.length !== ED25519_PUBKEY_SIZE) {
    throw new Error(`key for ${witnessId} is not 32 bytes`);
  }
  if (signature.length !== ED25519_SIG_SIZE) {
    return false;
  }
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

export function verifyMlDsa44(
  witnessId: string,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array
): boolean {
  if (signature.length !== MLDSA44_SIG_SIZE) {
    throw new Error(`ML-DSA-44 signature for ${witnessId} is not ${MLDSA44_SIG_SIZE} bytes`);
  }
  if (publicKey.length !== MLDSA44_PUBKEY_SIZE) {
    return false;
  }
  try {
    return ml_dsa44.verify(publicKey, message, signature);
  } catch {
    return false;
  }
}
