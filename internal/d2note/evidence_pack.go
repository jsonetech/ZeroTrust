package d2note

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// EvidencePackManifest mirrors NexusZT's exported Auditor Evidence Pack manifest (schemaVersion "1.0").
type EvidencePackManifest struct {
	SchemaVersion          string                 `json:"schemaVersion"`
	System                 EvidenceSystemSummary  `json:"system"`
	Retention              EvidenceRetentionInfo  `json:"retention"`
	Envelopes              []EvidenceEnvelopeItem `json:"envelopes"`
	TestReports            []EvidenceReportItem   `json:"testReports"`
	ComplianceArticles     []string               `json:"complianceArticles"`
	RetentionSealReceiptID string                 `json:"retentionSealReceiptId"`
	ExportedAtUnix         uint64                 `json:"exportedAtUnix"`
}

// EvidenceSystemSummary captures the inventory fields checked in an evidence pack.
type EvidenceSystemSummary struct {
	SystemID       string                 `json:"systemId"`
	Version        string                 `json:"version"`
	Name           string                 `json:"name"`
	Role           string                 `json:"role"`
	RiskTier       string                 `json:"riskTier"`
	RetentionClass string                 `json:"retentionClass"`
	BlockedDeploy  bool                   `json:"blockedDeploy"`
	Assessment63   *EvidenceAssessment63  `json:"assessment6_3,omitempty"`
}

// EvidenceAssessment63 captures Art. 6(3) classification fields.
type EvidenceAssessment63 struct {
	AnnexIIIPoint     string `json:"annexIiiPoint,omitempty"`
	PerformsProfiling bool   `json:"performsProfiling"`
	Exemption         string `json:"exemption"`
}

// EvidenceRetentionInfo captures forward-only WORM retention metadata.
type EvidenceRetentionInfo struct {
	SystemID           string `json:"systemId"`
	RetentionClass     string `json:"retentionClass"`
	MinRetainUntilUnix uint64 `json:"minRetainUntilUnix"`
	WormBucketURI      string `json:"wormBucketUri,omitempty"`
	UpdatedAtUnix      uint64 `json:"updatedAtUnix"`
}

// EvidenceEnvelopeItem wraps a change envelope record (`2(f)`).
type EvidenceEnvelopeItem struct {
	ReceiptID string                  `json:"receiptId"`
	Payload   EvidenceEnvelopePayload `json:"payload"`
}

// EvidenceEnvelopePayload holds the envelope identity and bounds.
type EvidenceEnvelopePayload struct {
	EnvelopeID           string `json:"envelopeId"`
	SystemID             string `json:"systemId"`
	BaselineMetricBps    uint32 `json:"baselineMetricBps"`
	AllowedMetricDeltaBps uint32 `json:"allowedMetricDeltaBps"`
}

// EvidenceReportItem wraps a validation test report record (`2(g)`).
type EvidenceReportItem struct {
	ReceiptID string                `json:"receiptId"`
	Payload   EvidenceReportPayload `json:"payload"`
}

// EvidenceReportPayload holds the test report fields checked for envelope drift.
type EvidenceReportPayload struct {
	SystemID       string `json:"systemId"`
	EnvelopeID     string `json:"envelopeId,omitempty"`
	SuiteID        string `json:"suiteId"`
	WithinEnvelope *bool  `json:"withinEnvelope,omitempty"`
}

// EvidencePackVerdict summarizes validation results for an Auditor Evidence Pack.
type EvidencePackVerdict struct {
	OK                   bool     `json:"ok"`
	SystemID             string   `json:"systemId,omitempty"`
	SystemVersion        string   `json:"systemVersion,omitempty"`
	RetentionClass       string   `json:"retentionClass,omitempty"`
	ComplianceCount      int      `json:"complianceCount"`
	EnvelopeCount        int      `json:"envelopeCount"`
	TestReportCount      int      `json:"testReportCount"`
	OutOfEnvelopeCount   int      `json:"outOfEnvelopeCount"`
	RetentionSealReceipt string   `json:"retentionSealReceiptId,omitempty"`
	Warnings             []string `json:"warnings,omitempty"`
	Errors               []string `json:"errors,omitempty"`
}

var (
	validRiskTiers = map[string]bool{
		"prohibited":          true,
		"high_risk_annex_i":   true,
		"high_risk_annex_iii": true,
		"limited_art50":       true,
		"minimal":             true,
	}
	validRoles = map[string]bool{
		"provider":         true,
		"deployer":         true,
		"component_vendor": true,
		"rebrander_art25":  true,
	}
	validRetentionClasses = map[string]bool{
		"six_months": true,
		"six_years":  true,
		"ten_years":  true,
	}
)

// ParseEvidencePack accepts either a raw EvidencePackManifest JSON document or
// the gateway's `{ "manifest": { ... }, "retentionSeal": { ... } }` envelope.
func ParseEvidencePack(raw []byte) (EvidencePackManifest, error) {
	var wrapper struct {
		Manifest json.RawMessage `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return EvidencePackManifest{}, fmt.Errorf("invalid evidence pack JSON: %w", err)
	}
	payload := raw
	if len(wrapper.Manifest) > 0 && string(wrapper.Manifest) != "null" {
		payload = wrapper.Manifest
	}
	var manifest EvidencePackManifest
	if err := json.Unmarshal(payload, &manifest); err != nil {
		return EvidencePackManifest{}, fmt.Errorf("invalid evidence pack manifest: %w", err)
	}
	if manifest.SchemaVersion == "" {
		return EvidencePackManifest{}, errors.New("missing schemaVersion")
	}
	return manifest, nil
}

// VerifyEvidencePack validates the manifest invariants fail-closed.
func VerifyEvidencePack(manifest EvidencePackManifest) EvidencePackVerdict {
	v := EvidencePackVerdict{
		SystemID:             manifest.System.SystemID,
		SystemVersion:        manifest.System.Version,
		RetentionClass:       manifest.Retention.RetentionClass,
		ComplianceCount:      len(manifest.ComplianceArticles),
		EnvelopeCount:        len(manifest.Envelopes),
		TestReportCount:      len(manifest.TestReports),
		RetentionSealReceipt: manifest.RetentionSealReceiptID,
	}

	if manifest.SchemaVersion != "1.0" {
		v.Errors = append(v.Errors, fmt.Sprintf("unsupported schemaVersion %q (expected \"1.0\")", manifest.SchemaVersion))
	}
	if strings.TrimSpace(manifest.System.SystemID) == "" {
		v.Errors = append(v.Errors, "missing system.systemId")
	}
	if strings.TrimSpace(manifest.System.Version) == "" {
		v.Errors = append(v.Errors, "missing system.version")
	}
	if strings.TrimSpace(manifest.System.Name) == "" {
		v.Errors = append(v.Errors, "missing system.name")
	}
	if !validRoles[manifest.System.Role] {
		v.Errors = append(v.Errors, fmt.Sprintf("invalid system.role %q", manifest.System.Role))
	}
	if !validRiskTiers[manifest.System.RiskTier] {
		v.Errors = append(v.Errors, fmt.Sprintf("invalid system.riskTier %q", manifest.System.RiskTier))
	}
	if !validRetentionClasses[manifest.System.RetentionClass] {
		v.Errors = append(v.Errors, fmt.Sprintf("invalid system.retentionClass %q", manifest.System.RetentionClass))
	}
	if manifest.System.Assessment63 != nil {
		ex := manifest.System.Assessment63.Exemption
		if manifest.System.Assessment63.PerformsProfiling && ex != "" && ex != "none" {
			v.Errors = append(v.Errors, "profiling excludes Art. 6(3) exemption")
		}
	}
	if manifest.System.RiskTier == "prohibited" && !manifest.System.BlockedDeploy {
		v.Errors = append(v.Errors, "prohibited system must set blockedDeploy=true")
	}

	if manifest.Retention.SystemID != manifest.System.SystemID {
		v.Errors = append(v.Errors, "retention.systemId does not match system.systemId")
	}
	if !validRetentionClasses[manifest.Retention.RetentionClass] {
		v.Errors = append(v.Errors, fmt.Sprintf("invalid retention.retentionClass %q", manifest.Retention.RetentionClass))
	}
	if manifest.Retention.MinRetainUntilUnix < manifest.ExportedAtUnix {
		v.Errors = append(v.Errors, "retention.minRetainUntilUnix precedes exportedAtUnix")
	}
	if strings.TrimSpace(manifest.RetentionSealReceiptID) == "" {
		v.Errors = append(v.Errors, "missing retentionSealReceiptId")
	}
	if len(manifest.ComplianceArticles) == 0 {
		v.Errors = append(v.Errors, "missing complianceArticles")
	} else {
		seen := make(map[string]bool, len(manifest.ComplianceArticles))
		for _, art := range manifest.ComplianceArticles {
			if strings.TrimSpace(art) == "" {
				v.Errors = append(v.Errors, "empty entry in complianceArticles")
			} else if seen[art] {
				v.Errors = append(v.Errors, fmt.Sprintf("duplicate entry %q in complianceArticles", art))
			}
			seen[art] = true
		}
	}

	envIDs := make(map[string]bool, len(manifest.Envelopes))
	for _, env := range manifest.Envelopes {
		if env.Payload.EnvelopeID == "" || env.ReceiptID == "" {
			v.Errors = append(v.Errors, "change envelope missing receiptId or envelopeId")
			continue
		}
		if env.Payload.SystemID != manifest.System.SystemID {
			v.Errors = append(v.Errors, fmt.Sprintf("envelope %q belongs to different systemId %q", env.Payload.EnvelopeID, env.Payload.SystemID))
		}
		envIDs[env.Payload.EnvelopeID] = true
	}

	for _, rep := range manifest.TestReports {
		if rep.ReceiptID == "" || rep.Payload.SuiteID == "" {
			v.Errors = append(v.Errors, "test report missing receiptId or suiteId")
			continue
		}
		if rep.Payload.SystemID != manifest.System.SystemID {
			v.Errors = append(v.Errors, fmt.Sprintf("test report %q belongs to different systemId %q", rep.Payload.SuiteID, rep.Payload.SystemID))
		}
		if rep.Payload.EnvelopeID != "" && !envIDs[rep.Payload.EnvelopeID] {
			v.Warnings = append(v.Warnings, fmt.Sprintf("test report %q references unknown envelopeId %q", rep.Payload.SuiteID, rep.Payload.EnvelopeID))
		}
		if rep.Payload.WithinEnvelope != nil && !*rep.Payload.WithinEnvelope {
			v.OutOfEnvelopeCount++
			v.Warnings = append(v.Warnings, fmt.Sprintf("test report %q breached change envelope", rep.Payload.SuiteID))
		}
	}

	v.OK = len(v.Errors) == 0
	return v
}
