"""Offline validator for NexusZT Auditor Evidence Pack manifests (schemaVersion 1.0).

Strict mode (A3-3): shape invariants plus cryptographic retentionSeal
authentication against caller-supplied trust keys. Fail-closed: fabricated
seals and tampered manifests fail with exit 18/10; --allow-unverified opts into
an explicit UNVERIFIED status (never OK/0).
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from .crypto import ED25519_PUBKEY_SIZE, ED25519_SIG_SIZE, is_zero_key, verify_ed25519

RECEIPT_V12_DOMAIN = b"nexus-acp/receipt/v1.2\x00"

VALID_RISK_TIERS = frozenset({
    "prohibited",
    "high_risk_annex_i",
    "high_risk_annex_iii",
    "limited_art50",
    "minimal",
})
VALID_ROLES = frozenset({
    "provider",
    "deployer",
    "component_vendor",
    "rebrander_art25",
})
VALID_RETENTION_CLASSES = frozenset({
    "six_months",
    "six_years",
    "ten_years",
})


# ---------------------------------------------------------------------------
# Shape validation (fail-closed), shared by strict and legacy paths.
# ---------------------------------------------------------------------------

def _get_str(obj: Any, key: str) -> str:
    if isinstance(obj, dict):
        v = obj.get(key)
        return v if isinstance(v, str) else ""
    return ""


def _get_u64(obj: Any, key: str) -> int:
    if isinstance(obj, dict):
        v = obj.get(key)
        if isinstance(v, bool):
            return 0
        if isinstance(v, int):
            return v
    return 0


def _is_dict(v: Any) -> bool:
    return isinstance(v, dict)


def verify_evidence_pack_shape(manifest: dict[str, Any]) -> dict[str, Any]:
    """Validate EvidencePackManifest invariants fail-closed (no seal crypto)."""
    errors: list[str] = []
    warnings: list[str] = []

    system = manifest.get("system") if _is_dict(manifest.get("system")) else {}
    retention = manifest.get("retention") if _is_dict(manifest.get("retention")) else {}
    envelopes = manifest.get("envelopes") if isinstance(manifest.get("envelopes"), list) else []
    reports = manifest.get("testReports") if isinstance(manifest.get("testReports"), list) else []
    articles = manifest.get("complianceArticles") if isinstance(manifest.get("complianceArticles"), list) else []
    seal_id = str(manifest.get("retentionSealReceiptId") or "")
    exported_at = _get_u64(manifest, "exportedAtUnix")

    if manifest.get("schemaVersion") != "1.0":
        errors.append(f"unsupported schemaVersion {manifest.get('schemaVersion')!r} (expected \"1.0\")")

    sys_id = _get_str(system, "systemId")
    if not sys_id.strip():
        errors.append("missing system.systemId")
    if not str(system.get("version") or "").strip():
        errors.append("missing system.version")
    if not str(system.get("name") or "").strip():
        errors.append("missing system.name")
    if system.get("role") not in VALID_ROLES:
        errors.append(f"invalid system.role {system.get('role')!r}")
    if system.get("riskTier") not in VALID_RISK_TIERS:
        errors.append(f"invalid system.riskTier {system.get('riskTier')!r}")
    if system.get("retentionClass") not in VALID_RETENTION_CLASSES:
        errors.append(f"invalid system.retentionClass {system.get('retentionClass')!r}")

    assessment = system.get("assessment6_3")
    if _is_dict(assessment):
        exemption = str(assessment.get("exemption") or "none")
        if assessment.get("performsProfiling") is True and exemption != "none":
            errors.append("profiling excludes Art. 6(3) exemption")

    if system.get("riskTier") == "prohibited" and system.get("blockedDeploy") is not True:
        errors.append("prohibited system must set blockedDeploy=true")

    if retention.get("systemId") != sys_id:
        errors.append("retention.systemId does not match system.systemId")
    if retention.get("retentionClass") not in VALID_RETENTION_CLASSES:
        errors.append(f"invalid retention.retentionClass {retention.get('retentionClass')!r}")
    if _get_u64(retention, "minRetainUntilUnix") < exported_at:
        errors.append("retention.minRetainUntilUnix precedes exportedAtUnix")
    if not seal_id.strip():
        errors.append("missing retentionSealReceiptId")

    if not articles:
        errors.append("missing complianceArticles")
    else:
        seen: set[str] = set()
        for art in articles:
            s = str(art or "")
            if not s.strip():
                errors.append("empty entry in complianceArticles")
            elif s in seen:
                errors.append(f"duplicate entry {s!r} in complianceArticles")
            seen.add(s)

    env_ids: set[str] = set()
    for env in envelopes:
        if not isinstance(env, dict):
            errors.append("invalid change envelope entry")
            continue
        payload = env.get("payload") if isinstance(env.get("payload"), dict) else {}
        eid = str(payload.get("envelopeId") or "")
        rid = str(env.get("receiptId") or "")
        if not eid or not rid:
            errors.append("change envelope missing receiptId or envelopeId")
            continue
        if payload.get("systemId") != sys_id:
            errors.append(f"envelope {eid!r} belongs to different systemId")
        env_ids.add(eid)

    out_of_envelope = 0
    for rep in reports:
        if not isinstance(rep, dict):
            errors.append("invalid test report entry")
            continue
        payload = rep.get("payload") if isinstance(rep.get("payload"), dict) else {}
        sid = str(payload.get("suiteId") or "")
        rid = str(rep.get("receiptId") or "")
        if not sid or not rid:
            errors.append("test report missing receiptId or suiteId")
            continue
        if payload.get("systemId") != sys_id:
            errors.append(f"test report {sid!r} belongs to different systemId")
        env_ref = payload.get("envelopeId")
        if env_ref and str(env_ref) not in env_ids:
            warnings.append(f"test report {sid!r} references unknown envelopeId {env_ref!r}")
        if payload.get("withinEnvelope") is False:
            out_of_envelope += 1
            warnings.append(f"test report {sid!r} breached change envelope")

    return {
        "ok": len(errors) == 0,
        "systemId": sys_id,
        "systemVersion": str(system.get("version") or ""),
        "retentionClass": str(retention.get("retentionClass") or ""),
        "complianceCount": len(articles),
        "envelopeCount": len(envelopes),
        "testReportCount": len(reports),
        "outOfEnvelopeCount": out_of_envelope,
        "retentionSealReceiptId": seal_id,
        "warnings": warnings,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Canonical manifest-byte extraction (the bytes the retentionSeal signs).
# ---------------------------------------------------------------------------

def _raw_json_object_value(raw: bytes, key: str) -> tuple[bytes | None, bool]:
    """Extract the exact raw JSON bytes of a top-level object property.

    Preserves the signed manifest bytes without re-serialization, mirroring
    Go rawJSONObjectValue.
    """
    needle = b'"' + key.encode("utf-8") + b'"'
    idx = raw.find(needle)
    if idx < 0:
        return None, False
    i = idx + len(needle)
    while i < len(raw) and raw[i:i + 1] in (b" ", b"\t", b"\r", b"\n"):
        i += 1
    if i >= len(raw) or raw[i:i + 1] != b":":
        return None, False
    i += 1
    while i < len(raw) and raw[i:i + 1] in (b" ", b"\t", b"\r", b"\n"):
        i += 1
    if i >= len(raw) or raw[i:i + 1] != b"{":
        return None, False
    start = i
    depth = 0
    in_string = False
    escaped = False
    for j in range(i, len(raw)):
        c = raw[j:j + 1]
        if in_string:
            if escaped:
                escaped = False
            elif c == b"\\":
                escaped = True
            elif c == b'"':
                in_string = False
            continue
        if c == b'"':
            in_string = True
        elif c == b"{":
            depth += 1
        elif c == b"}":
            depth -= 1
            if depth == 0:
                return raw[start : j + 1], True
    return None, False


def parse_evidence_pack_document(raw: bytes) -> tuple[dict[str, Any], dict[str, Any] | None, bytes]:
    """Parse a raw manifest or the gateway `{manifest, retentionSeal}` envelope.

    Returns (manifest, seal_or_none, manifest_canon_bytes). The canonical bytes
    are the exact manifest JSON that the retentionSeal authenticates.
    """
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid evidence pack JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("evidence pack JSON must be an object")

    manifest_raw = raw
    seal: dict[str, Any] | None = None
    if isinstance(data.get("manifest"), dict):
        extracted, ok = _raw_json_object_value(raw, "manifest")
        if not ok:
            raise ValueError("invalid evidence pack manifest wrapper")
        manifest_raw = extracted
        if isinstance(data.get("retentionSeal"), dict):
            seal = data["retentionSeal"]

    manifest, _ = parse_evidence_pack(manifest_raw)
    return manifest, seal, manifest_raw


def parse_evidence_pack(raw: bytes | str) -> tuple[dict[str, Any], None]:
    """Backward-compatible: accept raw manifest or {manifest, retentionSeal} envelope.

    Returns (manifest, None) — seal handling is in parse_evidence_pack_document.
    """
    data = json.loads(raw) if isinstance(raw, (bytes, bytearray)) else json.loads(raw.encode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("evidence pack JSON must be an object")
    if isinstance(data.get("manifest"), dict):
        data = data["manifest"]
    if not data.get("schemaVersion"):
        raise ValueError("missing schemaVersion")
    return data, None


# ---------------------------------------------------------------------------
# Retention seal cryptographic verification.
# ---------------------------------------------------------------------------

def verify_retention_seal(
    manifest: dict[str, Any],
    seal: dict[str, Any] | None,
    manifest_canon: bytes,
    trusted_keys: list[bytes],
) -> tuple[int, str | None]:
    """Validate the signed retentionSeal against the manifest and trust keys.

    Returns (exit_code, error_or_none): 18 for trust/policy failures, 10 for
    cryptographic failures, 0 on success.
    """
    if not trusted_keys:
        return 18, "evidence pack requires trust keys (--policy receipt_keys/logs or --trust-keys)"
    if seal is None:
        return 10, "missing signed retentionSeal: evidence pack cannot be authenticated"
    if seal.get("alg") != "Ed25519":
        return 10, "retentionSeal alg must be Ed25519"
    if seal.get("receiptId") == "" or seal.get("receiptId") != manifest.get("retentionSealReceiptId"):
        return 10, "retentionSeal receiptId does not match manifest retentionSealReceiptId"

    pub_hex = seal.get("publicKeyHex", "")
    kid = seal.get("kid", "")
    payload_sha = seal.get("payloadSha256", "")
    sig_hex = seal.get("signatureHex", "")
    if (
        not isinstance(pub_hex, str) or len(pub_hex) != 64
        or not _is_lowercase_hex(pub_hex)
        or not isinstance(kid, str) or len(kid) != 16
        or not _is_lowercase_hex(kid)
        or not isinstance(payload_sha, str) or len(payload_sha) != 64
        or not _is_lowercase_hex(payload_sha)
        or not isinstance(sig_hex, str) or len(sig_hex) != 128
        or not _is_lowercase_hex(sig_hex)
    ):
        return 10, "retentionSeal has invalid hex fields"

    try:
        pub_key = bytes.fromhex(pub_hex)
    except ValueError:
        return 10, "retentionSeal publicKeyHex is invalid or all-zero"
    if len(pub_key) != ED25519_PUBKEY_SIZE or is_zero_key(pub_key):
        return 10, "retentionSeal publicKeyHex is invalid or all-zero"
    if not any(pk == pub_key for pk in trusted_keys):
        return 18, "retentionSeal publicKeyHex is not trusted by policy or trust-keys"
    expected_kid = hashlib.sha256(pub_key).hexdigest()[:16]
    if expected_kid != kid:
        return 10, "retentionSeal kid differs from SHA-256(publicKey)[:8]"
    manifest_hash = hashlib.sha256(manifest_canon).hexdigest()
    if manifest_hash != payload_sha:
        return 10, "retentionSeal payloadSha256 differs from manifest hash"
    try:
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return 10, "retentionSeal signatureHex decode failed"
    if len(sig) != ED25519_SIG_SIZE:
        return 10, "retentionSeal signatureHex decode failed"
    msg = RECEIPT_V12_DOMAIN + manifest_canon
    if not verify_ed25519("retentionSeal", sig, msg, pub_key):
        return 10, "retentionSeal Ed25519 signature invalid"
    return 0, None


def _is_lowercase_hex(s: str) -> bool:
    return bool(s) and all(c in "0123456789abcdef" for c in s)


# ---------------------------------------------------------------------------
# Strict verification: shape + seal crypto.
# ---------------------------------------------------------------------------

def verify_evidence_pack_strict(
    manifest: dict[str, Any],
    seal: dict[str, Any] | None,
    manifest_canon: bytes,
    trusted_keys: list[bytes],
    allow_unverified: bool = False,
) -> dict[str, Any]:
    """Apply shape invariants plus cryptographic retentionSeal authentication (A3-3).

    Fail-closed on fabricated/tampered packs (exit 18/10). --allow-unverified
    opts into UNVERIFIED + distinct exit (never OK/0) when the seal is absent or
    untrusted.
    """
    v = verify_evidence_pack_shape(manifest)
    code, err = verify_retention_seal(manifest, seal, manifest_canon, trusted_keys)
    if err is not None:
        if allow_unverified and (code == 18 or "missing signed retentionSeal" in err):
            v["status"] = "UNVERIFIED"
            v["exit_code"] = 18
            v["errors"] = list(v.get("errors", [])) + [f"UNVERIFIED: {err} (--allow-unverified)"]
        else:
            v["status"] = "FAIL"
            v["exit_code"] = code
            v["errors"] = list(v.get("errors", [])) + [err]
    if v.get("status") is None:
        if v["errors"]:
            v["status"] = "FAIL"
            v["exit_code"] = 4
        else:
            v["status"] = "OK"
            v["exit_code"] = 0
    v["ok"] = v["status"] == "OK" and not v["errors"]
    return v


# ---------------------------------------------------------------------------
# Legacy (non-strict) API kept for backward compatibility.
# ---------------------------------------------------------------------------

def verify_evidence_pack(manifest: dict[str, Any] | tuple[dict[str, Any], None]) -> dict[str, Any]:
    """Validate EvidencePackManifest invariants fail-closed (no seal crypto).

    Accepts either a manifest dict or the (manifest, None) tuple returned by
    parse_evidence_pack for backward compatibility.
    """
    if isinstance(manifest, tuple):
        manifest = manifest[0]
    return verify_evidence_pack_shape(manifest)


# ---------------------------------------------------------------------------
# CLI.
# ---------------------------------------------------------------------------

def _fail(code: int, msg: str) -> int:
    print(f"FAIL: {msg}", file=sys.stderr)
    return code


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    json_out = "--json" in args
    filtered = [a for a in args if a != "--json"]

    policy_file: str | None = None
    trust_keys_dir: str | None = None
    allow_unverified = False
    path: str | None = None

    i = 0
    while i < len(filtered):
        arg = filtered[i]
        if arg == "--policy":
            if i + 1 >= len(filtered):
                return _fail(2, "--policy requires a file path")
            i += 1
            policy_file = filtered[i]
        elif arg == "--trust-keys":
            if i + 1 >= len(filtered):
                return _fail(2, "--trust-keys requires a directory path")
            i += 1
            trust_keys_dir = filtered[i]
        elif arg == "--allow-unverified":
            allow_unverified = True
        elif arg.startswith("-"):
            return _fail(2, f"unknown flag: {arg}")
        elif path is None:
            path = arg
        else:
            return _fail(2, f"unexpected argument: {arg}")
        i += 1

    if path is None:
        print("usage: python -m d2note.evidence_pack <pack-dir|manifest.json> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]", file=sys.stderr)
        return 2

    # Load policy + trust keys.
    from .policy import Policy, load_policy, merge_witness_keys, read_witness_keys_dir

    policy: Policy | None = None
    if policy_file:
        try:
            policy = load_policy(policy_file)
        except OSError as exc:
            return _fail(3, f"policy not readable: {exc}")
        except Exception as exc:
            return _fail(4, f"policy invalid: {exc}")
    if trust_keys_dir:
        try:
            keys = read_witness_keys_dir(trust_keys_dir)
            policy = merge_witness_keys(policy, keys)
        except OSError as exc:
            return _fail(3, f"trust-keys/ not readable: {exc}")

    trusted_keys = policy.trusted_receipt_keys() if policy else []

    # Read the pack document (dir -> manifest.json/evidence-pack.json).
    p = Path(path)
    if p.is_dir():
        raw: bytes | None = None
        for name in ("manifest.json", "evidence-pack.json"):
            cand = p / name
            if cand.is_file():
                try:
                    raw = cand.read_bytes()
                except OSError:
                    raw = None
                break
        if raw is None:
            return _fail(3, "manifest.json not found in evidence pack directory")
    else:
        try:
            raw = p.read_bytes()
        except OSError as exc:
            return _fail(3, f"read manifest: {exc}")

    # Parse document (manifest + optional wrapper seal).
    try:
        manifest, seal, manifest_canon = parse_evidence_pack_document(raw)
    except ValueError as exc:
        return _fail(4, str(exc))

    # A separate retentionSeal.json in a pack directory takes priority over a wrapper seal.
    if p.is_dir():
        seal_cand = p / "retentionSeal.json"
        if seal_cand.is_file():
            try:
                file_seal_raw = seal_cand.read_bytes()
            except OSError:
                file_seal_raw = b""
            try:
                file_seal = json.loads(file_seal_raw)
            except json.JSONDecodeError as exc:
                return _fail(4, f"invalid retentionSeal.json: {exc}")
            if isinstance(file_seal, dict):
                seal = file_seal

    verdict = verify_evidence_pack_strict(manifest, seal, manifest_canon, trusted_keys, allow_unverified)
    if json_out:
        print(json.dumps(verdict, indent=2))
    elif verdict["ok"]:
        print(
            f"OK: {verdict['systemId']}@{verdict['systemVersion']} "
            f"({verdict['complianceCount']} articles, {verdict['envelopeCount']} envelopes, "
            f"{verdict['testReportCount']} reports, {verdict['outOfEnvelopeCount']} drift warnings)"
        )
    else:
        print(f"FAIL: {verdict['errors']}", file=sys.stderr)
    return verdict["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
