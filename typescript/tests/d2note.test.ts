import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  bytesToHex,
  decodeWitnessPublicKey,
  deriveKeyId,
  parseNoteD2,
  parsePolicyJSON,
  processSignatures,
  splitNoteLines,
  verifyQuorum,
  classifyError,
  EXIT_QUORUM,
} from "../src/d2note/index.js";

interface Manifest {
  origin: string;
  keys: {
    log_key_id_hex: string;
    witness_ml_pub_hex: string;
    witness_ml_key_id_hex: string;
    witness_ed2_pub_hex: string;
    witness_ed2_pub_b64: string;
  };
  cases: Array<{
    id: string;
    description: string;
    note_text: string;
    policy: unknown | null;
    keys_provided: boolean;
    expect_ok: boolean;
    expect_status: "OK" | "WARNING" | "FAIL";
    expect_exit: number;
    expect_legacy?: boolean;
  }>;
}

const manifestPath = path.resolve(import.meta.dirname, "../../testdata/vectors/manifest.json");
const manifest: Manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));

describe("D2/C2SP TypeScript shared vectors", () => {
  it("matches ML-DSA-44 key_id and base64 C2SP decoding (S1)", () => {
    const mlPub = decodeWitnessPublicKey(manifest.keys.witness_ml_pub_hex);
    expect(mlPub.length).toBe(1312);
    expect(bytesToHex(deriveKeyId("w-mldsa", 0x06, mlPub))).toBe(manifest.keys.witness_ml_key_id_hex);

    const ed2Hex = decodeWitnessPublicKey(manifest.keys.witness_ed2_pub_hex);
    const ed2B64 = decodeWitnessPublicKey(manifest.keys.witness_ed2_pub_b64);
    expect(ed2B64).toEqual(ed2Hex);
  });

  for (const tc of manifest.cases) {
    it(tc.id, () => {
      const policy = tc.policy ? parsePolicyJSON(JSON.stringify(tc.policy)) : undefined;
      try {
        const note = parseNoteD2(tc.note_text);
        if (note.isLegacy) {
          expect(tc.expect_legacy).toBe(true);
          expect(tc.expect_ok).toBe(false);
          expect(EXIT_QUORUM).toBe(tc.expect_exit);
          return;
        }
        const lines = splitNoteLines(tc.note_text);
        const sigLines = lines.length > 3 ? lines.slice(3) : [];
        processSignatures(note, sigLines, policy);
        const verdict = verifyQuorum(note, policy, note.logSignatureVerified, tc.keys_provided);
        expect(verdict.ok).toBe(tc.expect_ok);
        expect(verdict.status).toBe(tc.expect_status);
        expect(verdict.exit_code).toBe(tc.expect_exit);
      } catch (e) {
        expect(tc.expect_ok).toBe(false);
        expect(["FAIL", "UNVERIFIED"]).toContain(tc.expect_status);
        expect(classifyError((e as Error).message)).toBe(tc.expect_exit);
      }
    });
  }
});
