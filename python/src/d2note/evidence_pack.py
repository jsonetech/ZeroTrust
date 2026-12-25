"""Offline validator for NexusZT Auditor Evidence Pack manifests (schemaVersion 1.0)."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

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


def parse_evidence_pack(raw: bytes | str) -> dict[str, Any]:
    """Accept either a raw manifest or `{manifest, retentionSeal}` HTTP envelope."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("evidence pack JSON must be an object")
    if isinstance(data.get("manifest"), dict):
        data = data["manifest"]
    if not data.get("schemaVersion"):
        raise ValueError("missing schemaVersion")
    return data


def verify_evidence_pack(manifest: dict[str, Any]) -> dict[str, Any]:
    """Validate EvidencePackManifest invariants fail-closed."""
    errors: list[str] = []
    warnings: list[str] = []

    system = manifest.get("system") if isinstance(manifest.get("system"), dict) else {}
    retention = manifest.get("retention") if isinstance(manifest.get("retention"), dict) else {}
    envelopes = manifest.get("envelopes") if isinstance(manifest.get("envelopes"), list) else []
    reports = manifest.get("testReports") if isinstance(manifest.get("testReports"), list) else []
    articles = manifest.get("complianceArticles") if isinstance(manifest.get("complianceArticles"), list) else []
    seal_id = str(manifest.get("retentionSealReceiptId") or "")
    exported_at = int(manifest.get("exportedAtUnix") or 0)

    if manifest.get("schemaVersion") != "1.0":
        errors.append(f"unsupported schemaVersion {manifest.get('schemaVersion')!r}")

    sys_id = str(system.get("systemId") or "")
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
    if isinstance(assessment, dict):
        exemption = str(assessment.get("exemption") or "none")
        if assessment.get("performsProfiling") is True and exemption != "none":
            errors.append("profiling excludes Art. 6(3) exemption")

    if system.get("riskTier") == "prohibited" and system.get("blockedDeploy") is not True:
        errors.append("prohibited system must set blockedDeploy=true")

    if retention.get("systemId") != sys_id:
        errors.append("retention.systemId does not match system.systemId")
    if retention.get("retentionClass") not in VALID_RETENTION_CLASSES:
        errors.append(f"invalid retention.retentionClass {retention.get('retentionClass')!r}")
    if int(retention.get("minRetainUntilUnix") or 0) < exported_at:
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


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    json_out = "--json" in args
    paths = [a for a in args if a != "--json"]
    if len(paths) != 1:
        print("usage: python -m d2note.evidence_pack <manifest.json> [--json]", file=sys.stderr)
        return 2
    try:
        raw = Path(paths[0]).read_bytes()
    except OSError as exc:
        print(f"FAIL: read manifest: {exc}", file=sys.stderr)
        return 3
    try:
        manifest = parse_evidence_pack(raw)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 4
    verdict = verify_evidence_pack(manifest)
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
    return 0 if verdict["ok"] else 4


if __name__ == "__main__":
    raise SystemExit(main())
