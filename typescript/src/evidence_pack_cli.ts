#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import path from "node:path";
import { parseEvidencePack, parseSeal, verifyEvidencePackStrict } from "./d2note/evidence_pack.js";
import { loadPolicy } from "./d2note/policy.js";
import { decodePublicKey32 } from "./d2note/crypto.js";
import {
  EXIT_OK,
  EXIT_USAGE,
  EXIT_READ,
  EXIT_FORMAT,
  EXIT_CRYPTO,
  EXIT_POLICY,
} from "./d2note/verify.js";

const args = process.argv.slice(2);
const jsonOut = args.includes("--json");
const allowUnverified = args.includes("--allow-unverified");
const rest = args.filter((a) => a !== "--json" && a !== "--allow-unverified");

let policyFile: string | undefined;
let trustKeysDir: string | undefined;
for (let i = 0; i < rest.length; i++) {
  if (rest[i] === "--policy") {
    if (i + 1 >= rest.length) throw new Error("--policy requires a file path");
    policyFile = rest[++i];
  } else if (rest[i] === "--trust-keys") {
    if (i + 1 >= rest.length) throw new Error("--trust-keys requires a directory path");
    trustKeysDir = rest[++i];
  }
}
const paths = rest.filter((a) => !a.startsWith("-"));
if (paths.length !== 1 || !paths[0]) {
  console.error("usage: verify-evidence-pack <pack-dir> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]");
  process.exit(EXIT_USAGE);
}
const packDir = paths[0];

let manifest: Record<string, unknown>;
let manifestCanon: Uint8Array;
try {
  const manifestPath = path.join(packDir, "manifest.json");
  manifestCanon = new Uint8Array(fs.readFileSync(manifestPath));
  manifest = parseEvidencePack(new TextDecoder().decode(manifestCanon));
} catch (err) {
  const code = (err as NodeJS.ErrnoException).code === "ENOENT" ? EXIT_READ : EXIT_FORMAT;
  console.error(`FAIL: read manifest: ${(err as Error).message}`);
  process.exit(code);
}

let seal: { alg: string; kid: string; payloadSha256: string; publicKeyHex: string; signatureHex: string } | undefined;
try {
  const sealRaw = fs.readFileSync(path.join(packDir, "retentionSeal.json"), "utf8");
  seal = parseSeal(sealRaw);
} catch {
  // seal optional on disk; strict mode below requires it when keys are present
}

let trustedKeys: Uint8Array[] = [];
try {
  if (policyFile) {
    const policy = loadPolicy(policyFile);
    trustedKeys = [...policy.trustedReceiptKeys()];
  }
} catch (err) {
  console.error(`FAIL: read policy: ${(err as Error).message}`);
  process.exit(EXIT_READ);
}
if (trustKeysDir) {
  for (const entry of fs.readdirSync(trustKeysDir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".hex")) continue;
    const content = fs
      .readFileSync(path.join(trustKeysDir, entry.name), "utf-8")
      .replace(/\r\n/g, "")
      .replace(/\r/g, "")
      .replace(/\n/g, "")
      .trim();
    if (!content) continue;
    trustedKeys.push(decodePublicKey32(content));
  }
}

const verdict = verifyEvidencePackStrict(manifest, seal, manifestCanon, trustedKeys, allowUnverified);
if (jsonOut) {
  console.log(JSON.stringify(verdict, null, 2));
} else if (verdict.ok) {
  console.log(
    `OK: ${verdict.systemId}@${verdict.systemVersion} (${verdict.complianceCount} articles, ${verdict.envelopeCount} envelopes, ${verdict.testReportCount} reports, ${verdict.outOfEnvelopeCount} drift warnings)`
  );
} else {
  console.error(`FAIL: ${verdict.errors.join("; ")}`);
}
process.exit(verdict.exit_code);
