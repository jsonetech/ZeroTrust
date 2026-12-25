package d2note

import (
	"testing"
)

func TestVerifyEvidencePackValidAndWrapper(t *testing.T) {
	raw := []byte(`{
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
	}`)
	manifest, err := ParseEvidencePack(raw)
	if err != nil {
		t.Fatalf("ParseEvidencePack failed: %v", err)
	}
	v := VerifyEvidencePack(manifest)
	if !v.OK {
		t.Fatalf("expected OK, got errors: %v", v.Errors)
	}
	if v.OutOfEnvelopeCount != 1 {
		t.Fatalf("expected outOfEnvelopeCount=1, got %d", v.OutOfEnvelopeCount)
	}
	if len(v.Warnings) != 1 {
		t.Fatalf("expected 1 drift warning, got %v", v.Warnings)
	}
}

func TestVerifyEvidencePackRejectsProfilingExemptionAndShortRetention(t *testing.T) {
	raw := []byte(`{
		"schemaVersion": "1.0",
		"system": {
			"systemId": "sys-bad",
			"version": "1.0.0",
			"name": "Bad System",
			"role": "provider",
			"riskTier": "high_risk_annex_iii",
			"retentionClass": "ten_years",
			"blockedDeploy": false,
			"assessment6_3": {
				"performsProfiling": true,
				"exemption": "narrow_procedural_task6_3a"
			}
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
	}`)
	manifest, err := ParseEvidencePack(raw)
	if err != nil {
		t.Fatalf("ParseEvidencePack failed: %v", err)
	}
	v := VerifyEvidencePack(manifest)
	if v.OK {
		t.Fatal("expected failure")
	}
	if len(v.Errors) < 4 {
		t.Fatalf("expected >=4 errors, got %v", v.Errors)
	}
}
