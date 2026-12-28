package d2note

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func TestVerifyEvidencePackStrictRejectsFabricatedSeal(t *testing.T) {
	raw := []byte(`{
		"schemaVersion": "1.0",
		"system": {"systemId":"sys-1","version":"1.0.0","name":"System","role":"provider","riskTier":"minimal","retentionClass":"ten_years","blockedDeploy":false},
		"retention": {"systemId":"sys-1","retentionClass":"ten_years","minRetainUntilUnix":2100000000,"updatedAtUnix":1766680000},
		"envelopes": [],
		"testReports": [],
		"complianceArticles": ["EP-INVENTORY"],
		"retentionSealReceiptId": "r-seal-1",
		"exportedAtUnix": 1766680000
	}`)
	manifest, seal, canon, err := ParseEvidencePackDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trusted := [][]byte{pub}

	// No trust keys -> fail closed with policy exit 18.
	v := VerifyEvidencePackStrict(manifest, seal, canon, nil, false)
	if v.OK || v.Status != "FAIL" || v.ExitCode != 18 {
		t.Fatalf("expected strict FAIL 18 without trust keys, got %+v", v)
	}
	// --allow-unverified -> UNVERIFIED (never OK/0).
	v = VerifyEvidencePackStrict(manifest, seal, canon, nil, true)
	if v.OK || v.Status != "UNVERIFIED" || v.ExitCode != 18 {
		t.Fatalf("expected UNVERIFIED 18, got %+v", v)
	}
	// Trusted keys but no signed retentionSeal (fabricated "made-up" seal) -> crypto fail 10.
	v = VerifyEvidencePackStrict(manifest, seal, canon, trusted, false)
	if v.OK || v.Status != "FAIL" || v.ExitCode != 10 {
		t.Fatalf("expected strict FAIL 10 for fabricated pack, got %+v", v)
	}
	// Untrusted seal key -> policy fail 18.
	badDigest := sha256.Sum256(canon)
	badPubHash := sha256.Sum256(pub)
	badSeal := &EvidencePackSeal{
		ReceiptID:     "r-seal-1",
		Alg:           "Ed25519",
		Kid:           hex.EncodeToString(badPubHash[:8]),
		PayloadSHA256: hex.EncodeToString(badDigest[:]),
		PublicKeyHex:  hex.EncodeToString(pub),
		SignatureHex:  hex.EncodeToString(make([]byte, 64)),
	}
	v = VerifyEvidencePackStrict(manifest, badSeal, canon, [][]byte{make([]byte, 32)}, false)
	if v.OK || v.ExitCode != 18 {
		t.Fatalf("expected strict FAIL 18 for untrusted seal key, got %+v", v)
	}

	// Valid signed retentionSeal bound to the exact manifest bytes passes.
	sealPub, sealPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canon)
	pubHash := sha256.Sum256(sealPub)
	msg := append([]byte(ReceiptV12Domain), canon...)
	goodSeal := &EvidencePackSeal{
		ReceiptID:     "r-seal-1",
		Alg:           "Ed25519",
		Kid:           hex.EncodeToString(pubHash[:8]),
		PayloadSHA256: hex.EncodeToString(digest[:]),
		PublicKeyHex:  hex.EncodeToString(sealPub),
		SignatureHex:  hex.EncodeToString(ed25519.Sign(sealPriv, msg)),
	}
	v = VerifyEvidencePackStrict(manifest, goodSeal, canon, [][]byte{sealPub}, false)
	if !v.OK || v.Status != "OK" || v.ExitCode != 0 {
		t.Fatalf("expected OK for signed pack, got %+v", v)
	}
	// Single-byte tamper of signed manifest must fail.
	tampered := append([]byte(nil), canon...)
	tampered[10] ^= 0x01
	v = VerifyEvidencePackStrict(manifest, goodSeal, tampered, [][]byte{sealPub}, false)
	if v.OK || v.ExitCode != 10 {
		t.Fatalf("expected FAIL 10 for tampered manifest, got %+v", v)
	}
	// Wrapper with retentionSeal is parsed and exact canonical manifest bytes are preserved.
	sealJSON, err := json.Marshal(goodSeal)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := append(append([]byte(`{"manifest":`), canon...), append([]byte(`,"retentionSeal":`), sealJSON...)...)
	wrapped = append(wrapped, '}')
	_, parsedSeal, parsedCanon, err := ParseEvidencePackDocument(wrapped)
	if err != nil || parsedSeal == nil || string(parsedCanon) != string(canon) {
		t.Fatalf("wrapper parse failed: err=%v canonEqual=%v", err, string(parsedCanon) == string(canon))
	}
	v = VerifyEvidencePackStrict(manifest, parsedSeal, parsedCanon, [][]byte{sealPub}, false)
	if !v.OK || v.ExitCode != 0 {
		t.Fatalf("expected OK for wrapped signed pack, got %+v", v)
	}
}
