// SPDX-License-Identifier: Apache-2.0
import Foundation

public struct EvidencePackVerdict: Codable, Sendable {
    public let ok: Bool
    public let status: String?
    public let exitCode: Int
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
    private static let receiptV12Domain: [UInt8] = Array("nexus-acp/receipt/v1.2\0".utf8)
    private static let validRiskTiers: Set<String> = [
        "prohibited", "high_risk_annex_i", "high_risk_annex_iii", "limited_art50", "minimal",
    ]
    private static let validRoles: Set<String> = [
        "provider", "deployer", "component_vendor", "rebrander_art25",
    ]
    private static let validRetentionClasses: Set<String> = [
        "six_months", "six_years", "ten_years",
    ]

    // ------------------------------------------------------------------
    // Canonical manifest-byte extraction (exact bytes the seal signs).
    // ------------------------------------------------------------------

    private static func extractManifestBytes(_ raw: [UInt8]) throws -> [UInt8] {
        let needle = Array("\"manifest\"".utf8)
        guard let idx = indexOf(raw, needle) else {
            throw EvidencePackError.invalidJSON
        }
        var i = idx + needle.count
        while i < raw.count, isWs(raw[i]) { i += 1 }
        guard i < raw.count, raw[i] == UInt8(ascii: ":") else { throw EvidencePackError.invalidJSON }
        i += 1
        while i < raw.count, isWs(raw[i]) { i += 1 }
        guard i < raw.count, raw[i] == UInt8(ascii: "{") else { throw EvidencePackError.invalidJSON }
        var start = i
        var depth = 0
        var inString = false
        var escaped = false
        while i < raw.count {
            let c = Character(UnicodeScalar(raw[i]))
            if inString {
                if escaped { escaped = false }
                else if c == "\\" { escaped = true }
                else if c == "\"" { inString = false }
            } else {
                if c == "\"" { inString = true }
                else if c == "{" { depth += 1 }
                else if c == "}" {
                    depth -= 1
                    if depth == 0 {
                        return Array(raw[start...i])
                    }
                }
            }
            i += 1
        }
        throw EvidencePackError.invalidJSON
    }

    private static func isWs(_ b: UInt8) -> Bool { b == 0x20 || b == 0x09 || b == 0x0D || b == 0x0A }

    private static func indexOf(_ haystack: [UInt8], _ needle: [UInt8]) -> Int? {
        guard !needle.isEmpty, haystack.count >= needle.count else { return nil }
        for i in 0...(haystack.count - needle.count) {
            var match = true
            for j in 0..<needle.count {
                if haystack[i + j] != needle[j] { match = false; break }
            }
            if match { return i }
        }
        return nil
    }

    // ------------------------------------------------------------------
    // Parse: raw manifest or {manifest, retentionSeal} envelope.
    // ------------------------------------------------------------------

    public struct ParsedDocument {
        public let manifest: [String: Any]
        public let seal: [String: Any]?
        public let manifestCanon: [UInt8]

        /// Explicit public init: the synthesized memberwise initializer is
        /// internal, so callers in other modules (D2NoteCLI, the MCP server)
        /// cannot construct a ParsedDocument without this.
        public init(manifest: [String: Any], seal: [String: Any]?, manifestCanon: [UInt8]) {
            self.manifest = manifest
            self.seal = seal
            self.manifestCanon = manifestCanon
        }
    }

    public static func parseDocument(_ raw: Data) throws -> ParsedDocument {
        let rawBytes = [UInt8](raw)
        guard let obj = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
            throw EvidencePackError.invalidJSON
        }
        var manifest: [String: Any] = obj
        var manifestCanon: [UInt8] = rawBytes
        var seal: [String: Any]? = nil
        if let wrapped = obj["manifest"] as? [String: Any] {
            manifestCanon = try extractManifestBytes(rawBytes)
            manifest = wrapped
            if let s = obj["retentionSeal"] as? [String: Any] {
                seal = s
            }
        }
        guard let sv = manifest["schemaVersion"] as? String, !sv.isEmpty else {
            throw EvidencePackError.missingSchemaVersion
        }
        return ParsedDocument(manifest: manifest, seal: seal, manifestCanon: manifestCanon)
    }

    public static func parse(_ raw: Data) throws -> [String: Any] {
        try parseDocument(raw).manifest
    }

    // ------------------------------------------------------------------
    // Shape validation (fail-closed).
    // ------------------------------------------------------------------

    private static func str(_ dict: [String: Any], _ key: String) -> String {
        (dict[key] as? String) ?? ""
    }

    private static func u64(_ dict: [String: Any], _ key: String) -> UInt64 {
        if let n = dict[key] as? NSNumber { return n.uint64Value }
        return 0
    }

    public static func verifyShape(_ manifest: [String: Any]) -> (ok: Bool, warnings: [String], errors: [String], outOfEnvelope: Int) {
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

        return (errors.isEmpty, warnings, errors, outOfEnvelopeCount)
    }

    public static func verify(_ manifest: [String: Any]) -> EvidencePackVerdict {
        let (ok, warnings, errors, outOfEnvelope) = verifyShape(manifest)
        let system = (manifest["system"] as? [String: Any]) ?? [:]
        let retention = (manifest["retention"] as? [String: Any]) ?? [:]
        return EvidencePackVerdict(
            ok: ok, status: nil, exitCode: 0,
            systemId: str(system, "systemId"),
            systemVersion: str(system, "version"),
            retentionClass: str(retention, "retentionClass"),
            complianceCount: (manifest["complianceArticles"] as? [Any])?.count ?? 0,
            envelopeCount: (manifest["envelopes"] as? [Any])?.count ?? 0,
            testReportCount: (manifest["testReports"] as? [Any])?.count ?? 0,
            outOfEnvelopeCount: outOfEnvelope,
            retentionSealReceiptId: str(manifest, "retentionSealReceiptId"),
            warnings: warnings,
            errors: errors
        )
    }

    // ------------------------------------------------------------------
    // Retention seal cryptographic verification.
    // ------------------------------------------------------------------

    public struct SealResult {
        public let code: Int
        public let error: String?
    }

    public static func verifyRetentionSeal(_ manifest: [String: Any], _ seal: [String: Any]?, _ manifestCanon: [UInt8], _ trustedKeys: [[UInt8]]) -> SealResult {
        if trustedKeys.isEmpty {
            return SealResult(code: 18, error: "evidence pack requires trust keys (--policy receipt_keys/logs or --trust-keys)")
        }
        guard let seal else {
            return SealResult(code: 10, error: "missing signed retentionSeal: evidence pack cannot be authenticated")
        }
        guard str(seal, "alg") == "Ed25519" else {
            return SealResult(code: 10, error: "retentionSeal alg must be Ed25519")
        }
        let receiptId = str(seal, "receiptId")
        guard !receiptId.isEmpty, receiptId == str(manifest, "retentionSealReceiptId") else {
            return SealResult(code: 10, error: "retentionSeal receiptId does not match manifest retentionSealReceiptId")
        }
        let pubHex = str(seal, "publicKeyHex")
        let kid = str(seal, "kid")
        let payloadSha = str(seal, "payloadSha256")
        let sigHex = str(seal, "signatureHex")
        guard pubHex.count == 64 && isLowercaseHex(pubHex),
              kid.count == 16 && isLowercaseHex(kid),
              payloadSha.count == 64 && isLowercaseHex(payloadSha),
              sigHex.count == 128 && isLowercaseHex(sigHex) else {
            return SealResult(code: 10, error: "retentionSeal has invalid hex fields")
        }
        guard let pubKey = try? D2NoteCrypto.decodeHex(pubHex), pubKey.count == 32, !D2NoteCrypto.isZeroKey(pubKey) else {
            return SealResult(code: 10, error: "retentionSeal publicKeyHex is invalid or all-zero")
        }
        guard trustedKeys.contains(where: { $0 == pubKey }) else {
            return SealResult(code: 18, error: "retentionSeal publicKeyHex is not trusted by policy or trust-keys")
        }
        let expectedKid = D2NoteCrypto.bytesToHex(Array(D2NoteCrypto.sha256(pubKey).prefix(8)))
        guard expectedKid == kid else {
            return SealResult(code: 10, error: "retentionSeal kid differs from SHA-256(publicKey)[:8]")
        }
        let manifestHash = D2NoteCrypto.bytesToHex(D2NoteCrypto.sha256(manifestCanon))
        guard manifestHash == payloadSha else {
            return SealResult(code: 10, error: "retentionSeal payloadSha256 differs from manifest hash")
        }
        guard let sig = try? D2NoteCrypto.decodeHex(sigHex), sig.count == 64 else {
            return SealResult(code: 10, error: "retentionSeal signatureHex decode failed")
        }
        var msg = receiptV12Domain
        msg.append(contentsOf: manifestCanon)
        let ok = (try? D2NoteCrypto.verifyEd25519(witnessId: "retentionSeal", signature: sig, message: msg, publicKey: pubKey)) ?? false
        guard ok else {
            return SealResult(code: 10, error: "retentionSeal Ed25519 signature invalid")
        }
        return SealResult(code: 0, error: nil)
    }

    private static func isLowercaseHex(_ s: String) -> Bool {
        guard !s.isEmpty else { return false }
        return s.allSatisfy { ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") }
    }

    // ------------------------------------------------------------------
    // Strict verification: shape + seal crypto.
    // ------------------------------------------------------------------

    public static func verifyEvidencePackStrict(_ manifest: [String: Any], _ seal: [String: Any]?, _ manifestCanon: [UInt8], _ trustedKeys: [[UInt8]], _ allowUnverified: Bool) -> EvidencePackVerdict {
        let (shapeOk, warnings, shapeErrors, outOfEnvelope) = verifyShape(manifest)
        let system = (manifest["system"] as? [String: Any]) ?? [:]
        let retention = (manifest["retention"] as? [String: Any]) ?? [:]
        let articles = (manifest["complianceArticles"] as? [Any]) ?? []
        let envelopes = (manifest["envelopes"] as? [Any]) ?? []
        let reports = (manifest["testReports"] as? [Any]) ?? []
        let sysId = str(system, "systemId")
        let sysVersion = str(system, "version")
        let retClass = str(retention, "retentionClass")
        let sealId = str(manifest, "retentionSealReceiptId")

        let sr = verifyRetentionSeal(manifest, seal, manifestCanon, trustedKeys)
        var status: String? = nil
        var exitCode = 0
        var errors = shapeErrors

        if let err = sr.error {
            if allowUnverified && (sr.code == 18 || err.contains("missing signed retentionSeal")) {
                status = "UNVERIFIED"
                exitCode = 18
                errors = errors + ["UNVERIFIED: \(err) (--allow-unverified)"]
            } else {
                status = "FAIL"
                exitCode = sr.code
                errors = errors + [err]
            }
        } else if status == nil {
            if !shapeErrors.isEmpty {
                status = "FAIL"
                exitCode = 4
            } else {
                status = "OK"
                exitCode = 0
            }
        }

        let ok = status == "OK" && errors.isEmpty
        return EvidencePackVerdict(
            ok: ok, status: status, exitCode: exitCode,
            systemId: sysId,
            systemVersion: sysVersion,
            retentionClass: retClass,
            complianceCount: articles.count,
            envelopeCount: envelopes.count,
            testReportCount: reports.count,
            outOfEnvelopeCount: outOfEnvelope,
            retentionSealReceiptId: sealId,
            warnings: warnings,
            errors: errors
        )
    }
}
