import { bytesEqual, bytesToHex } from "./crypto.js";
import type { CheckpointNote } from "./parser.js";
import type { Policy } from "./policy.js";

export const EXIT_OK = 0;
export const EXIT_USAGE = 2;
export const EXIT_READ = 3;
export const EXIT_FORMAT = 4;
export const EXIT_CRYPTO = 10;
export const EXIT_QUORUM = 17;
export const EXIT_POLICY = 18;

export interface VerdictOutput {
  ok: boolean;
  status: "OK" | "WARNING" | "UNVERIFIED" | "FAIL";
  exit_code: number;
  origin?: string;
  tree_size?: number;
  root?: string;
  cosignatures: number;
  verified: number;
  legacy?: boolean;
  log_verified?: boolean;
  merkle_verified?: boolean;
  receipt_verified?: boolean;
  tsa_status?: string;
  message: string;
}

export function verifyRootAgainstJson(
  note: CheckpointNote,
  rootBin: Uint8Array,
  treeSizeJson: bigint
): void {
  if (!bytesEqual(note.root, rootBin)) {
    throw new Error("checkpoint.note root differs from root.bin");
  }
  if (note.treeSize !== treeSizeJson) {
    throw new Error(
      `checkpoint.note tree_size ${note.treeSize} differs from checkpoint.json ${treeSizeJson}`
    );
  }
}

export function validateLeafIndex(leafIndex: bigint, treeSize: bigint): void {
  if (leafIndex >= treeSize) {
    throw new Error(
      `checkpoint.json leaf_index ${leafIndex} must be less than tree_size ${treeSize}`
    );
  }
}

export function verifyQuorum(
  note: CheckpointNote,
  policy: Policy | undefined,
  logSignatureVerified: boolean,
  keysProvided: boolean,
  allowUnverified = false
): VerdictOutput {
  const cosigs = note.distinctCosignatures();
  const verified = note.verifiedCosignatures();
  const rootHex = bytesToHex(note.root);

  if (policy && policy.logVkeyForOrigin(note.origin) && !logSignatureVerified) {
    return {
      ok: false,
      status: "FAIL",
      exit_code: EXIT_POLICY,
      origin: note.origin,
      tree_size: Number(note.treeSize),
      root: rootHex,
      cosignatures: cosigs,
      verified,
      log_verified: logSignatureVerified,
      message: "log checkpoint signature required but not verified",
    };
  }

  if (cosigs >= 2 && verified === 0 && keysProvided) {
    return {
      ok: false,
      status: "FAIL",
      exit_code: EXIT_QUORUM,
      origin: note.origin,
      tree_size: Number(note.treeSize),
      root: rootHex,
      cosignatures: cosigs,
      verified,
      log_verified: logSignatureVerified,
      message:
        "at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)",
    };
  }

  if (cosigs >= 2 && verified >= 2) {
    return {
      ok: true,
      status: "OK",
      exit_code: EXIT_OK,
      origin: note.origin,
      tree_size: Number(note.treeSize),
      root: rootHex,
      cosignatures: cosigs,
      verified,
      log_verified: logSignatureVerified,
      message: `OK: checkpoint.note binds tree_size ${note.treeSize} and root ${rootHex} (${verified} cosignatures verified offline)`,
    };
  }

  if (cosigs >= 2 && verified === 0) {
    const common = {
      ok: false,
      exit_code: EXIT_QUORUM,
      origin: note.origin,
      tree_size: Number(note.treeSize),
      root: rootHex,
      cosignatures: cosigs,
      verified,
      log_verified: logSignatureVerified,
      message: `witness-keys absent: ${cosigs} cosignatures present, none verified`,
    };
    if (allowUnverified) {
      return { ...common, status: "UNVERIFIED" };
    }
    return { ...common, status: "FAIL", message: `FAIL: ${common.message}` };
  }

  if (cosigs >= 2 && verified >= 1 && verified < 2) {
    return {
      ok: false,
      status: "FAIL",
      exit_code: EXIT_QUORUM,
      origin: note.origin,
      tree_size: Number(note.treeSize),
      root: rootHex,
      cosignatures: cosigs,
      verified,
      log_verified: logSignatureVerified,
      message: `at least 2 witness cosignatures must verify with witness-keys, verified ${verified}`,
    };
  }

  return {
    ok: false,
    status: "FAIL",
    exit_code: EXIT_QUORUM,
    origin: note.origin,
    tree_size: Number(note.treeSize),
    root: rootHex,
    cosignatures: cosigs,
    verified,
    log_verified: logSignatureVerified,
    message: `checkpoint.note needs at least 2 witness cosignatures, found ${cosigs}`,
  };
}

export function classifyError(msg: string): number {
  if (
    msg.includes("log checkpoint signature required") ||
    msg.includes("log signature required but no log key")
  ) {
    return EXIT_POLICY;
  }
  if (msg.includes("log signature invalid") || msg.includes("key_id mismatch") || msg.includes("root differs")) {
    return EXIT_CRYPTO;
  }
  if (
    msg.includes("at least 2 witness cosignatures") ||
    msg.includes("needs at least 2 witness cosignatures")
  ) {
    return EXIT_QUORUM;
  }
  if (
    msg.includes("invalid D2 signature line") ||
    msg.includes("blank line") ||
    msg.includes("not base64") ||
    msg.includes("does not match origin") ||
    msg.includes("requires a blank line") ||
    msg.includes("truncated")
  ) {
    return EXIT_FORMAT;
  }
  return EXIT_QUORUM;
}
