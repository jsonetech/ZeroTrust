#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
import fs from "node:fs";
import { parseEvidencePack, verifyEvidencePack } from "./d2note/evidence_pack.js";

const args = process.argv.slice(2);
const jsonOut = args.includes("--json");
const paths = args.filter((a) => a !== "--json");
if (paths.length !== 1 || !paths[0]) {
  console.error("usage: verify-evidence-pack <manifest.json> [--json]");
  process.exit(2);
}

let raw: Buffer;
try {
  raw = fs.readFileSync(paths[0]);
} catch (err) {
  console.error(`FAIL: read manifest: ${(err as Error).message}`);
  process.exit(3);
}

let manifest: Record<string, unknown>;
try {
  manifest = parseEvidencePack(raw);
} catch (err) {
  console.error(`FAIL: ${(err as Error).message}`);
  process.exit(4);
}

const verdict = verifyEvidencePack(manifest);
if (jsonOut) {
  console.log(JSON.stringify(verdict, null, 2));
} else if (verdict.ok) {
  console.log(
    `OK: ${verdict.systemId}@${verdict.systemVersion} (${verdict.complianceCount} articles, ${verdict.envelopeCount} envelopes, ${verdict.testReportCount} reports, ${verdict.outOfEnvelopeCount} drift warnings)`
  );
} else {
  console.error(`FAIL: ${verdict.errors.join("; ")}`);
}
process.exit(verdict.ok ? 0 : 4);
