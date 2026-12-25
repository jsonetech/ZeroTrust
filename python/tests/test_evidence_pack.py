from __future__ import annotations

import json

from d2note.evidence_pack import parse_evidence_pack, verify_evidence_pack


def test_valid_wrapped_manifest_reports_drift_warning() -> None:
    raw = json.dumps({
        "manifest": {
            "schemaVersion": "1.0",
            "system": {
                "systemId": "sys-credit-01",
                "version": "1.0.0",
                "name": "Credit Scorer",
                "role": "provider",
                "riskTier": "high_risk_annex_iii",
                "retentionClass": "ten_years",
                "blockedDeploy": False,
            },
            "retention": {
                "systemId": "sys-credit-01",
                "retentionClass": "ten_years",
                "minRetainUntilUnix": 2100000000,
                "updatedAtUnix": 1766680000,
            },
            "envelopes": [
                {
                    "receiptId": "r-env-1",
                    "payload": {
                        "envelopeId": "env-1",
                        "systemId": "sys-credit-01",
                    },
                }
            ],
            "testReports": [
                {
                    "receiptId": "r-rep-1",
                    "payload": {
                        "systemId": "sys-credit-01",
                        "envelopeId": "env-1",
                        "suiteId": "suite-a",
                        "withinEnvelope": False,
                    },
                }
            ],
            "complianceArticles": ["EP-INVENTORY", "EP-RETENTION"],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000,
        }
    })
    verdict = verify_evidence_pack(parse_evidence_pack(raw))
    assert verdict["ok"] is True
    assert verdict["outOfEnvelopeCount"] == 1
    assert len(verdict["warnings"]) == 1


def test_rejects_profiling_exemption_and_retention_mismatch() -> None:
    raw = json.dumps({
        "schemaVersion": "1.0",
        "system": {
            "systemId": "sys-bad",
            "version": "1.0.0",
            "name": "Bad System",
            "role": "provider",
            "riskTier": "high_risk_annex_iii",
            "retentionClass": "ten_years",
            "blockedDeploy": False,
            "assessment6_3": {
                "performsProfiling": True,
                "exemption": "narrow_procedural_task6_3a",
            },
        },
        "retention": {
            "systemId": "sys-other",
            "retentionClass": "ten_years",
            "minRetainUntilUnix": 1700000000,
            "updatedAtUnix": 1700000000,
        },
        "envelopes": [],
        "testReports": [],
        "complianceArticles": [],
        "retentionSealReceiptId": "",
        "exportedAtUnix": 1766680000,
    })
    verdict = verify_evidence_pack(parse_evidence_pack(raw))
    assert verdict["ok"] is False
    assert len(verdict["errors"]) >= 4
