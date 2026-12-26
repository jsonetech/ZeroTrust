// SPDX-License-Identifier: Apache-2.0
import Foundation

public struct EvidencePackVerdict: Codable, Sendable {
    public let ok: Bool
    public let systemId: String
    public let systemVersion: String
    public let retentionClass: String
    public let complianceCount: Int
    public let envelopeCount: Int
    public let testReportCount: Int
    public let outOfEnvelopeCount: Int
    public let retentionSealReceiptId: String
    public let warnings: [String]
    public let errors: [String]
}

public enum EvidencePackError: Error, LocalizedError {
    case invalidJSON
    case missingSchemaVersion

    public var errorDescription: String? {
        switch self {
        case .invalidJSON: return "evidence pack JSON must be an object"
        case .missingSchemaVersion: return "missing schemaVersion"
        }
    }
}

public enum EvidencePack {
    private static let validRiskTiers: Set<String> = [
        "prohibited", "high_risk_annex_i", "high_risk_annex_iii", "limited_art50", "minimal",
    ]
    private static let validRoles: Set<String> = [
        "provider", "deployer", "component_vendor", "rebrander_art25",
    ]
    private static let validRetentionClasses: Set<String> = [
        "six_months", "six_years", "ten_years",
    ]

    public static func parse(_ raw: Data) throws -> [String: Any] {
        guard let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
            throw EvidencePackError.invalidJSON
        }
        let manifest = (obj["manifest"] as? [String: Any]) ?? obj
        guard let sv = manifest["schemaVersion"] as? String, !sv.isEmpty else {
            throw EvidencePackError.missingSchemaVersion
        }
        return manifest
    }

    private static func str(_ dict: [String: Any], _ key: String) -> String {
        (dict[key] as? String) ?? ""
    }

    private static func u64(_ dict: [String: Any], _ key: String) -> UInt64 {
        if let n = dict[key] as? NSNumber {
            return n.uint64Value
        }
        return 0
    }

    public static func verify(_ manifest: [String: Any]) -> EvidencePackVerdict {
        var errors: [String] = []
        var warnings: [String] = []

        let system = (manifest["system"] as? [String: Any]) ?? [:]
        let retention = (manifest["retention"] as? [String: Any]) ?? [:]
        let envelopes = (manifest["envelopes"] as? [Any]) ?? []
        let reports = (manifest["testReports"] as? [Any]) ?? []
        let articles = (manifest["complianceArticles"] as? [Any]) ?? []

        let schemaVersion = str(manifest, "schemaVersion")
        let sysId = str(system, "systemId")
        let sysVersion = str(system, "version")
        let sysName = str(system, "name")
        let role = str(system, "role")
        let riskTier = str(system, "riskTier")
        let sysRetention = str(system, "retentionClass")
        let retSysId = str(retention, "systemId")
        let retClass = str(retention, "retentionClass")
        let minRetain = u64(retention, "minRetainUntilUnix")
        let exportedAt = u64(manifest, "exportedAtUnix")
        let sealId = str(manifest, "retentionSealReceiptId")

        if schemaVersion != "1.0" {
            errors.append("unsupported schemaVersion \"\(schemaVersion)\" (expected \"1.0\")")
        }
        if sysId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { errors.append("missing system.systemId") }
        if sysVersion.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { errors.append("missing system.version") }
        if sysName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { errors.append("missing system.name") }
        if !validRoles.contains(role) { errors.append("invalid system.role \"\(role)\"") }
        if !validRiskTiers.contains(riskTier) { errors.append("invalid system.riskTier \"\(riskTier)\"") }
        if !validRetentionClasses.contains(sysRetention) { errors.append("invalid system.retentionClass \"\(sysRetention)\"") }

        if let assess = system["assessment6_3"] as? [String: Any] {
            let profiling = (assess["performsProfiling"] as? Bool) ?? false
            let exemption = str(assess, "exemption")
            if profiling && !exemption.isEmpty && exemption != "none" {
                errors.append("profiling excludes Art. 6(3) exemption")
            }
        }
        let blockedDeploy = (system["blockedDeploy"] as? Bool) ?? false
        if riskTier == "prohibited" && !blockedDeploy {
            errors.append("prohibited system must set blockedDeploy=true")
        }

        if retSysId != sysId { errors.append("retention.systemId does not match system.systemId") }
        if !validRetentionClasses.contains(retClass) { errors.append("invalid retention.retentionClass \"\(retClass)\"") }
        if minRetain < exportedAt { errors.append("retention.minRetainUntilUnix precedes exportedAtUnix") }
        if sealId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { errors.append("missing retentionSealReceiptId") }

        if articles.isEmpty {
            errors.append("missing complianceArticles")
        } else {
            var seen = Set<String>()
            for rawArt in articles {
                let value = (rawArt as? String) ?? ""
                if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    errors.append("empty entry in complianceArticles")
                } else if !seen.insert(value).inserted {
                    errors.append("duplicate entry \"\(value)\" in complianceArticles")
                }
            }
        }

        var envIds = Set<String>()
        for rawEnv in envelopes {
            guard let env = rawEnv as? [String: Any] else {
                errors.append("invalid change envelope entry")
                continue
            }
            let payload = (env["payload"] as? [String: Any]) ?? [:]
            let eid = str(payload, "envelopeId")
            let rid = str(env, "receiptId")
            if eid.isEmpty || rid.isEmpty {
                errors.append("change envelope missing receiptId or envelopeId")
                continue
            }
            if str(payload, "systemId") != sysId {
                errors.append("envelope \"\(eid)\" belongs to different systemId")
            }
            envIds.insert(eid)
        }

        var outOfEnvelopeCount = 0
        for rawRep in reports {
            guard let rep = rawRep as? [String: Any] else {
                errors.append("invalid test report entry")
                continue
            }
            let payload = (rep["payload"] as? [String: Any]) ?? [:]
            let sid = str(payload, "suiteId")
            let rid = str(rep, "receiptId")
            if sid.isEmpty || rid.isEmpty {
                errors.append("test report missing receiptId or suiteId")
                continue
            }
            if str(payload, "systemId") != sysId {
                errors.append("test report \"\(sid)\" belongs to different systemId")
            }
            let envRef = str(payload, "envelopeId")
            if !envRef.isEmpty && !envIds.contains(envRef) {
                warnings.append("test report \"\(sid)\" references unknown envelopeId \"\(envRef)\"")
            }
            if let within = payload["withinEnvelope"] as? Bool, !within {
                outOfEnvelopeCount += 1
                warnings.append("test report \"\(sid)\" breached change envelope")
            }
        }

        return EvidencePackVerdict(
            ok: errors.isEmpty,
            systemId: sysId,
            systemVersion: sysVersion,
            retentionClass: retClass,
            complianceCount: articles.count,
            envelopeCount: envelopes.count,
            testReportCount: reports.count,
            outOfEnvelopeCount: outOfEnvelopeCount,
            retentionSealReceiptId: sealId,
            warnings: warnings,
            errors: errors
        )
    }
}
