#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  EXIT_CRYPTO,
  EXIT_FORMAT,
  EXIT_QUORUM,
  EXIT_READ,
  EXIT_USAGE,
  Policy,
  PolicyFormatError,
  type VerdictOutput,
  classifyError,
  loadPolicy,
  mergeWitnessKeys,
  parseNoteD2,
  processSignatures,
  readWitnessKeysDir,
  splitNoteLines,
  validateLeafIndex,
  verifyBundleArtifacts,
  verifyQuorum,
  verifyRootAgainstJson,
} from "./d2note/index.js";
import { decodePublicKey32 } from "./d2note/crypto.js";

interface CliOptions {
  bundleDir?: string;
  noteFile?: string;
  witnessKeysDir?: string;
  trustKeysDir?: string;
  policyFile?: string;
  allowUnverified: boolean;
  jsonOutput: boolean;
}

function fail(code: number, message: string): VerdictOutput {
  return {
    ok: false,
    status: "FAIL",
    exit_code: code,
    cosignatures: 0,
    verified: 0,
    message,
  };
}

function parseArgs(args: string[]): CliOptions {
  if (args.length === 0) {
    throw new Error(
      "usage: d2note-verify <bundle-dir> [witness-keys-dir] [--policy <file>] [--json] | d2note-verify --note <file> [--witness-keys <dir>] [--policy <file>] [--json]"
    );
  }
  const opts: CliOptions = { jsonOutput: false, allowUnverified: false };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "verify") continue;
    if (arg === "--policy") {
      if (i + 1 >= args.length) throw new Error("--policy requires a file path");
      opts.policyFile = args[++i];
    } else if (arg === "--trust-keys") {
      if (i + 1 >= args.length) throw new Error("--trust-keys requires a directory path");
      opts.trustKeysDir = args[++i];
    } else if (arg === "--allow-unverified") {
      opts.allowUnverified = true;
    } else if (arg === "--note") {
      if (i + 1 >= args.length) throw new Error("--note requires a file path");
      opts.noteFile = args[++i];
    } else if (arg === "--witness-keys") {
      if (i + 1 >= args.length) throw new Error("--witness-keys requires a directory path");
      opts.witnessKeysDir = args[++i];
    } else if (arg === "--json") {
      opts.jsonOutput = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`unknown flag: ${arg}`);
    } else if (!opts.bundleDir && !opts.noteFile) {
      opts.bundleDir = arg;
    } else if (!opts.witnessKeysDir) {
      opts.witnessKeysDir = arg;
    } else {
      throw new Error(`unexpected positional argument: ${arg}`);
    }
  }
  if (!opts.bundleDir && !opts.noteFile) {
    throw new Error("must specify <bundle-dir> or --note <file>");
  }
  return opts;
}

export function run(opts: CliOptions): VerdictOutput {
  let policy: Policy | undefined;
  if (opts.policyFile) {
    try {
      policy = loadPolicy(opts.policyFile);
    } catch (e) {
      if (e instanceof PolicyFormatError) {
        return fail(EXIT_FORMAT, `policy invalid: ${e.message}`);
      }
      return fail(EXIT_READ, `policy not readable: ${(e as Error).message}`);
    }
  }

  let rootBin: Uint8Array | undefined;
  let treeSizeJson: bigint | undefined;
  let leafIndexJson: bigint | undefined;
  let noteText: string;

  if (opts.bundleDir) {
    try {
      const cpRaw = fs.readFileSync(path.join(opts.bundleDir, "checkpoint.json"), "utf-8");
      const cp = JSON.parse(cpRaw) as { root: string; tree_size: number; leaf_index: number };
      if (typeof cp.root !== "string" || cp.root.length !== 64 || !/^[0-9a-f]+$/.test(cp.root)) {
        return fail(EXIT_FORMAT, "checkpoint.json root must be 64 lowercase hex characters");
      }
      treeSizeJson = BigInt(cp.tree_size);
      leafIndexJson = BigInt(cp.leaf_index);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code === "ENOENT" ? EXIT_READ : EXIT_FORMAT;
      return fail(code, (e as Error).message);
    }

    try {
      rootBin = new Uint8Array(fs.readFileSync(path.join(opts.bundleDir, "root.bin")));
    } catch (e) {
      return fail(EXIT_READ, `root.bin not readable: ${(e as Error).message}`);
    }
    if (rootBin.length !== 32) {
      return fail(EXIT_FORMAT, "root.bin must be exactly 32 bytes");
    }

    const notePath = opts.noteFile ?? path.join(opts.bundleDir, "checkpoint.note");
    try {
      noteText = fs.readFileSync(notePath, "utf-8");
    } catch (e) {
      return fail(EXIT_READ, `checkpoint.note not readable: ${(e as Error).message}`);
    }
  } else {
    try {
      noteText = fs.readFileSync(opts.noteFile!, "utf-8");
    } catch (e) {
      return fail(EXIT_READ, `checkpoint.note not readable: ${(e as Error).message}`);
    }
  }

  let note;
  try {
    note = parseNoteD2(noteText);
  } catch (e) {
    return fail(EXIT_FORMAT, (e as Error).message);
  }

  if (note.isLegacy) {
    return {
      ok: false,
      status: "FAIL",
      exit_code: EXIT_QUORUM,
      origin: note.origin,
      cosignatures: 0,
      verified: 0,
      legacy: true,
      message: `legacy origin ${note.origin} is not witnessed (D2 not applicable)`,
    };
  }

  let merkleVerified = false;
  let receiptVerified = false;
  let tsaStatus: string | undefined;
  let keysProvided = false;
  let trustedKeys: Uint8Array[] = [];
  if (rootBin !== undefined && treeSizeJson !== undefined && leafIndexJson !== undefined) {
    try {
      verifyRootAgainstJson(note, rootBin, treeSizeJson);
    } catch (e) {
      return fail(EXIT_CRYPTO, (e as Error).message);
    }
    try {
      validateLeafIndex(leafIndexJson, treeSizeJson);
    } catch (e) {
      return fail(EXIT_FORMAT, (e as Error).message);
    }
    trustedKeys = policy ? [...policy.trustedReceiptKeys()] : [];
    if (opts.witnessKeysDir) {
      try {
        const witnessKeys = readWitnessKeysDir(opts.witnessKeysDir);
        policy = mergeWitnessKeys(policy, witnessKeys);
        keysProvided = true;
        trustedKeys = policy ? [...policy.trustedReceiptKeys()] : [];
      } catch (e) {
        return fail(EXIT_READ, `witness-keys/ not readable: ${(e as Error).message}`);
      }
    }
    if (opts.trustKeysDir) {
      try {
        trustedKeys = [...trustedKeys, ...readTrustKeysDir(opts.trustKeysDir)];
      } catch (e) {
        return fail(EXIT_READ, `trust-keys/ not readable: ${(e as Error).message}`);
      }
    }
    if (policy) keysProvided = true;

    const bundleCheck = verifyBundleArtifacts(opts.bundleDir!, leafIndexJson, treeSizeJson, note.root, trustedKeys);
    if (bundleCheck.error) {
      return fail(bundleCheck.exitCode, bundleCheck.error);
    }
    merkleVerified = bundleCheck.result.merkleVerified;
    receiptVerified = bundleCheck.result.receiptVerified;
    tsaStatus = bundleCheck.result.tsaStatus;
  }

  const lines = splitNoteLines(noteText);
  const sigLines = lines.length > 3 ? lines.slice(3) : [];
  try {
    processSignatures(note, sigLines, policy ?? new Policy());
  } catch (e) {
    const msg = (e as Error).message;
    return fail(classifyError(msg), msg);
  }

  const verdict = verifyQuorum(note, policy, note.logSignatureVerified, keysProvided, opts.allowUnverified);
  if (merkleVerified) verdict.merkle_verified = true;
  if (receiptVerified) verdict.receipt_verified = true;
  if (tsaStatus) verdict.tsa_status = tsaStatus;
  return verdict;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
if (isMain) {
  let opts: CliOptions;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`FAIL: ${(e as Error).message}`);
    process.exit(EXIT_USAGE);
  }

  const out = run(opts);
  if (opts.jsonOutput) {
    console.log(JSON.stringify(out, null, 2));
  } else if (out.ok) {
    console.log(out.message);
  } else {
    console.error(`FAIL: ${out.message}`);
  }
  process.exit(out.exit_code);
}

function readTrustKeysDir(dir: string): Uint8Array[] {
  const keys: Uint8Array[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".hex")) continue;
    const content = fs
      .readFileSync(path.join(dir, entry.name), "utf-8")
      .replace(/\r\n/g, "")
      .replace(/\r/g, "")
      .replace(/\n/g, "")
      .trim();
    if (!content) continue;
    keys.push(decodePublicKey32(content));
  }
  return keys;
}
