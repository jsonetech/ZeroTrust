import { describe, expect, it } from "vitest";
import { parseEvidencePack, verifyEvidencePack } from "../src/d2note/evidence_pack.js";

describe("evidence_pack", () => {
  it("accepts wrapped manifest and flags out-of-envelope drift warning", () => {
    const raw = JSON.stringify({
      manifest: {
        schemaVersion: "1.0",
        system: {
          systemId: "sys-credit-01",
          version: "1.0.0",
          name: "Credit Scorer",
          role: "provider",
          riskTier: "high_risk_annex_iii",
          retentionClass: "ten_years",
          blockedDeploy: false,
        },
        retention: {
          systemId: "sys-credit-01",
          retentionClass: "ten_years",
          minRetainUntilUnix: 2100000000,
          updatedAtUnix: 1766680000,
        },
        envelopes: [
          { receiptId: "r-env-1", payload: { envelopeId: "env-1", systemId: "sys-credit-01", baselineMetricBps: 9000, allowedMetricDeltaBps: 200 } },
        ],
        testReports: [
          { receiptId: "r-rep-1", payload: { systemId: "sys-credit-01", envelopeId: "env-1", suiteId: "suite-a", withinEnvelope: false } },
        ],
        complianceArticles: ["EP-INVENTORY", "EP-TRACEABILITY", "EP-OVERSIGHT", "EP-RETENTION"],
        retentionSealReceiptId: "r-seal-1",
        exportedAtUnix: 1766680000,
      },
    });
    const manifest = parseEvidencePack(raw);
    const verdict = verifyEvidencePack(manifest);
    expect(verdict.ok).toBe(true);
    expect(verdict.outOfEnvelopeCount).toBe(1);
    expect(verdict.warnings).toHaveLength(1);
  });

  it("rejects profiling exemption, mismatched retention, and missing seal", () => {
    const raw = JSON.stringify({
      schemaVersion: "1.0",
      system: {
        systemId: "sys-bad",
        version: "1.0.0",
        name: "Bad System",
        role: "provider",
        riskTier: "high_risk_annex_iii",
        retentionClass: "ten_years",
        blockedDeploy: false,
        assessment6_3: { performsProfiling: true, exemption: "narrow_procedural_task6_3a" },
      },
      retention: {
        systemId: "sys-other",
        retentionClass: "ten_years",
        minRetainUntilUnix: 1700000000,
        updatedAtUnix: 1700000000,
      },
      envelopes: [],
      testReports: [],
      complianceArticles: [],
      retentionSealReceiptId: "",
      exportedAtUnix: 1766680000,
    });
    const verdict = verifyEvidencePack(parseEvidencePack(raw));
    expect(verdict.ok).toBe(false);
    expect(verdict.errors.length).toBeGreaterThanOrEqual(4);
  });
});
