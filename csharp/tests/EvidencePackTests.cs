// SPDX-License-Identifier: Apache-2.0
using System.Text;
using D2Note.Verify;
using Xunit;

namespace D2Note.Verify.Tests;

public sealed class EvidencePackTests
{
    [Fact]
    public void AcceptsWrappedManifestAndReportsDriftWarning()
    {
        var raw = Encoding.UTF8.GetBytes("""
        {
          "manifest": {
            "schemaVersion": "1.0",
            "system": {
              "systemId": "sys-credit-01",
              "version": "1.0.0",
              "name": "Credit Scorer",
              "role": "provider",
              "riskTier": "high_risk_annex_iii",
              "retentionClass": "ten_years",
              "blockedDeploy": false
            },
            "retention": {
              "systemId": "sys-credit-01",
              "retentionClass": "ten_years",
              "minRetainUntilUnix": 2100000000,
              "updatedAtUnix": 1766680000
            },
            "envelopes": [
              {"receiptId": "r-env-1", "payload": {"envelopeId": "env-1", "systemId": "sys-credit-01", "baselineMetricBps": 9000, "allowedMetricDeltaBps": 200}}
            ],
            "testReports": [
              {"receiptId": "r-rep-1", "payload": {"systemId": "sys-credit-01", "envelopeId": "env-1", "suiteId": "suite-a", "withinEnvelope": false}}
            ],
            "complianceArticles": ["EP-INVENTORY", "EP-TRACEABILITY", "EP-OVERSIGHT", "EP-RETENTION"],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000
          }
        }
        """);
        var verdict = EvidencePack.VerifyEvidencePack(EvidencePack.ParseEvidencePack(raw));
        Assert.True(verdict.Ok);
        Assert.Equal(1, verdict.OutOfEnvelopeCount);
        Assert.Single(verdict.Warnings);
    }

    [Fact]
    public void RejectsProfilingExemptionAndShortRetention()
    {
        var raw = Encoding.UTF8.GetBytes("""
        {
          "schemaVersion": "1.0",
          "system": {
            "systemId": "sys-bad",
            "version": "1.0.0",
            "name": "Bad System",
            "role": "provider",
            "riskTier": "high_risk_annex_iii",
            "retentionClass": "ten_years",
            "blockedDeploy": false,
            "assessment6_3": { "performsProfiling": true, "exemption": "narrow_procedural_task6_3a" }
          },
          "retention": {
            "systemId": "sys-other",
            "retentionClass": "ten_years",
            "minRetainUntilUnix": 1700000000,
            "updatedAtUnix": 1700000000
          },
          "envelopes": [],
          "testReports": [],
          "complianceArticles": [],
          "retentionSealReceiptId": "",
          "exportedAtUnix": 1766680000
        }
        """);
        var verdict = EvidencePack.VerifyEvidencePack(EvidencePack.ParseEvidencePack(raw));
        Assert.False(verdict.Ok);
        Assert.True(verdict.Errors.Count >= 4);
    }
}
