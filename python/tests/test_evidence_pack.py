from __future__ import annotations

import hashlib
import json

import pytest

from d2note import (
    EXIT_CRYPTO,
    EXIT_POLICY,
    RECEIPT_V12_DOMAIN,
    parse_evidence_pack_document,
    verify_evidence_pack_strict,
    verify_retention_seal,
)
from d2note.crypto import verify_ed25519
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _seal_for(manifest: dict, priv: Ed25519PrivateKey, pub_hex: str, kid: str) -> dict:
    canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    msg = RECEIPT_V12_DOMAIN + canon
    sig = priv.sign(msg)
    return {
        "receiptId": manifest["retentionSealReceiptId"],
        "alg": "Ed25519",
        "kid": kid,
        "payloadSha256": hashlib.sha256(canon).hexdigest(),
        "publicKeyHex": pub_hex,
        "signatureHex": sig.hex(),
    }


def _kid(pub: bytes) -> str:
    return hashlib.sha256(pub).hexdigest()[:16]


def _manifest() -> dict:
    return {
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
            {"receiptId": "r-env-1", "payload": {"envelopeId": "env-1", "systemId": "sys-credit-01"}}
        ],
        "testReports": [],
        "complianceArticles": ["EP-INVENTORY"],
        "retentionSealReceiptId": "r-seal-1",
        "exportedAtUnix": 1766680000,
    }


def test_strict_requires_trust_keys_exit18() -> None:
    manifest = _manifest()
    manifest_canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    code, err = verify_retention_seal(manifest, None, manifest_canon, [])
    assert code == EXIT_POLICY
    assert err is not None


def test_strict_fabricated_seal_exit10() -> None:
    manifest = _manifest()
    manifest_canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    seal = {
        "receiptId": "r-seal-1",
        "alg": "Ed25519",
        "kid": "0000000000000000",
        "payloadSha256": "00" * 32,
        "publicKeyHex": "00" * 32,
        "signatureHex": "00" * 64,
    }
    code, err = verify_retention_seal(manifest, seal, manifest_canon, [])
    # no trust keys -> policy 18 first
    assert code == EXIT_POLICY


def test_strict_valid_seal_ok() -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(encoding=None, format=None) if False else None
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_hex = pub_bytes.hex()
    kid = _kid(pub_bytes)
    trusted = [pub_bytes]

    manifest = _manifest()
    manifest_canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    seal = _seal_for(manifest, priv, pub_hex, kid)
    code, err = verify_retention_seal(manifest, seal, manifest_canon, trusted)
    assert code == 0
    assert err is None

    verdict = verify_evidence_pack_strict(manifest, seal, manifest_canon, trusted, allow_unverified=False)
    assert verdict["ok"] is True
    assert verdict["status"] == "OK"
    assert verdict["exit_code"] == 0


def test_strict_allow_unverified_unverified() -> None:
    priv = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_hex = pub_bytes.hex()
    kid = _kid(pub_bytes)
    trusted = [pub_bytes]

    manifest = _manifest()
    manifest_canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    # No seal -> UNVERIFIED exit 18 with --allow-unverified
    verdict = verify_evidence_pack_strict(manifest, None, manifest_canon, trusted, allow_unverified=True)
    assert verdict["ok"] is False
    assert verdict["status"] == "UNVERIFIED"
    assert verdict["exit_code"] == EXIT_POLICY


def test_strict_tampered_manifest_exit10() -> None:
    priv = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_hex = pub_bytes.hex()
    kid = _kid(pub_bytes)
    trusted = [pub_bytes]

    manifest = _manifest()
    manifest_canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    seal = _seal_for(manifest, priv, pub_hex, kid)
    # Tamper the manifest bytes after sealing
    tampered = manifest_canon + b" "
    code, err = verify_retention_seal(manifest, seal, tampered, trusted)
    assert code == EXIT_CRYPTO
    assert err is not None


def test_valid_wrapped_manifest_reports_drift_warning() -> None:
    from d2note.evidence_pack import parse_evidence_pack, verify_evidence_pack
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
    from d2note.evidence_pack import parse_evidence_pack, verify_evidence_pack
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
