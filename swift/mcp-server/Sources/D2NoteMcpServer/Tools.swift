// SPDX-License-Identifier: Apache-2.0
import D2Note
import Foundation

/// A tool was called with invalid or missing arguments.
public struct ToolParamError: Error {
    public let message: String
    public init(_ message: String) {
        self.message = message
    }
}

/// Outcome of a tool invocation: the text content plus whether the error
/// came from the caller's arguments (isError in the MCP tool result).
public struct ToolResult {
    public let text: String
    public let isParamError: Bool
}

/// The three read-only MCP tools. All verification is delegated to the
/// D2Note engine; the tools only orchestrate I/O and trust-anchor merging.
public enum Tools {
    // ------------------------------------------------------------------
    // Argument helpers (mirror the Java Tools helpers).
    // ------------------------------------------------------------------

    private static func requiredString(_ args: [String: Any]?, _ name: String, _ errorMessage: String) throws -> String {
        guard let value = args?[name] as? String, !value.isEmpty else {
            throw ToolParamError(errorMessage)
        }
        return value
    }

    private static func optionalString(_ args: [String: Any]?, _ name: String, _ tool: String) throws -> String? {
        guard let raw = args?[name] else { return nil }
        if raw is NSNull { return nil }
        guard let value = raw as? String else {
            throw ToolParamError("\(tool): \(name) must be a string")
        }
        return value
    }

    /// Coerce a boolean flag; non-boolean values are falsy (never throws).
    private static func boolFlag(_ args: [String: Any]?, _ name: String) -> Bool {
        (args?[name] as? Bool) ?? false
    }

    private static func isLowercaseHex64(_ s: String) -> Bool {
        s.count == 64 && s.allSatisfy { ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") }
    }

    /// Integral unsigned JSON number, or nil. Rejects strings, bools,
    /// non-integers and negatives (mirrors the C jm "is_uint" check).
    private static func jsonUInt64(_ obj: [String: Any], _ key: String) -> UInt64? {
        guard let number = obj[key] as? NSNumber else { return nil }
        let double = number.doubleValue
        guard double >= 0, double == double.rounded(.down), double < 9.22e18 else { return nil }
        return number.uint64Value
    }

    /// Compact single-line JSON serialization of a tool payload.
    private static func encode(_ payload: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let text = String(data: data, encoding: .utf8) else {
            return "{\"ok\":false,\"status\":\"FAIL\",\"exit_code\":4,\"message\":\"payload serialization failed\"}"
        }
        return text
    }

    private static func d2Payload(ok: Bool, status: String, exitCode: Int, message: String, details: [String: Any]) -> ToolResult {
        let payload: [String: Any] = [
            "ok": ok,
            "status": status,
            "exit_code": exitCode,
            "message": message,
            "details": details,
        ]
        return ToolResult(text: encode(payload), isParamError: false)
    }

    /// Error payload for verify_d2 (mirrors the Java d2Fail shape).
    private static func d2Fail(_ exitCode: Int, _ message: String) -> ToolResult {
        let details: [String: Any] = [
            "ok": false,
            "status": "FAIL",
            "exit_code": exitCode,
            "cosignatures": 0,
            "verified": 0,
            "message": message,
        ]
        return d2Payload(ok: false, status: "FAIL", exitCode: exitCode, message: message, details: details)
    }

    /// Error payload for verify_evidence_pack (mirrors the Java evFail
    /// shape; camelCase detail keys like EvidencePackVerdict).
    private static func evFail(_ exitCode: Int, _ errors: [String]) -> ToolResult {
        let message = errors.joined(separator: "; ")
        let details: [String: Any] = [
            "ok": false,
            "status": "FAIL",
            "exitCode": exitCode,
            "systemId": "",
            "systemVersion": "",
            "retentionClass": "",
            "complianceCount": 0,
            "envelopeCount": 0,
            "testReportCount": 0,
            "outOfEnvelopeCount": 0,
            "retentionSealReceiptId": "",
            "warnings": [String](),
            "errors": errors,
        ]
        let payload: [String: Any] = [
            "ok": false,
            "status": "FAIL",
            "exit_code": exitCode,
            "message": message,
            "details": details,
        ]
        return ToolResult(text: encode(payload), isParamError: false)
    }

    // ------------------------------------------------------------------
    // verify_d2
    // ------------------------------------------------------------------

    /// Offline D2/C2SP verification over a checkpoint bundle. Fail-closed:
    /// without trusted keys the result is FAIL/UNVERIFIED with a non-zero
    /// exit code, never ok=true / exit_code 0.
    public static func runVerifyD2(config: ServerConfig, args: [String: Any]?) throws -> ToolResult {
        let bundleDir = try requiredString(args, "bundle_dir", "verify_d2 requires bundle_dir (string)")
        let witnessKeysDir = try optionalString(args, "witness_keys_dir", "verify_d2")
        let policyFile = try optionalString(args, "policy_file", "verify_d2")
        let allowUnverified = boolFlag(args, "allow_unverified")
        // "json" is accepted for schema compatibility; output is always structured.

        let sources = PolicySources.build(
            config: config,
            policyFile: policyFile,
            witnessKeysDir: witnessKeysDir,
            trustKeysDir: nil
        )

        // checkpoint.json
        let checkpointPath = (bundleDir as NSString).appendingPathComponent("checkpoint.json")
        guard let checkpointData = try? Data(contentsOf: URL(fileURLWithPath: checkpointPath)) else {
            return d2Fail(D2NoteQuorum.exitRead, "checkpoint.json not readable")
        }
        guard let checkpoint = (try? JSONSerialization.jsonObject(with: checkpointData)) as? [String: Any] else {
            return d2Fail(D2NoteQuorum.exitFormat, "checkpoint.json must be a JSON object")
        }
        guard let rootHex = checkpoint["root"] as? String, isLowercaseHex64(rootHex),
              let treeSizeJson = jsonUInt64(checkpoint, "tree_size"),
              let leafIndexJson = jsonUInt64(checkpoint, "leaf_index") else {
            return d2Fail(D2NoteQuorum.exitFormat, "checkpoint.json root must be 64 lowercase hex characters and tree_size/leaf_index must be integers")
        }

        // root.bin
        let rootBinPath = (bundleDir as NSString).appendingPathComponent("root.bin")
        guard let rootBinData = try? Data(contentsOf: URL(fileURLWithPath: rootBinPath)) else {
            return d2Fail(D2NoteQuorum.exitRead, "root.bin not readable")
        }
        guard rootBinData.count == 32 else {
            return d2Fail(D2NoteQuorum.exitFormat, "root.bin must be exactly 32 bytes")
        }
        let rootBin = [UInt8](rootBinData)

        // checkpoint.note
        let notePath = (bundleDir as NSString).appendingPathComponent("checkpoint.note")
        guard let noteText = try? String(contentsOfFile: notePath, encoding: .utf8) else {
            return d2Fail(D2NoteQuorum.exitRead, "checkpoint.note not readable")
        }

        let note: CheckpointNote
        do {
            note = try D2NoteParser.parseNoteD2(noteText)
        } catch {
            return d2Fail(D2NoteQuorum.exitFormat, error.localizedDescription)
        }

        if note.isLegacy {
            return d2Fail(D2NoteQuorum.exitQuorum, "legacy origin \(note.origin) is not witnessed (D2 not applicable)")
        }

        // Root / tree_size / leaf_index cross-checks against checkpoint.json.
        if note.root != rootBin {
            return d2Fail(D2NoteQuorum.exitCrypto, "checkpoint.note root differs from root.bin")
        }
        if note.treeSize != treeSizeJson {
            return d2Fail(D2NoteQuorum.exitCrypto, "checkpoint.note tree_size \(note.treeSize) differs from checkpoint.json \(treeSizeJson)")
        }
        if leafIndexJson >= treeSizeJson {
            return d2Fail(D2NoteQuorum.exitFormat, "checkpoint.json leaf_index \(leafIndexJson) must be less than tree_size \(treeSizeJson)")
        }

        // Bundle artifacts (Merkle inclusion + receipt + TSA) with the
        // merged trusted receipt keys.
        let bundleCheck = D2NoteBundle.verifyBundleArtifacts(
            bundleDir: bundleDir,
            leafIndex: leafIndexJson,
            treeSize: treeSizeJson,
            root: note.root,
            trustedKeys: sources.trustedReceiptKeys
        )
        if let bundleError = bundleCheck.error {
            return d2Fail(bundleCheck.exitCode, bundleError)
        }
        let bundle = bundleCheck.result

        // Witness cosignature quorum.
        let lines = D2NoteParser.splitNoteLines(noteText)
        let sigLines = lines.count > 3 ? Array(lines[3...]) : []
        do {
            try D2NoteParser.processSignatures(note: note, sigLines: sigLines, policy: sources.policy)
        } catch {
            return d2Fail(D2NoteQuorum.classifyError(error.localizedDescription), error.localizedDescription)
        }

        let verdict = D2NoteQuorum.verify(
            note: note,
            policy: sources.policy,
            logSignatureVerified: note.logSignatureVerified,
            keysProvided: sources.keysProvided,
            allowUnverified: allowUnverified
        )

        var details: [String: Any] = [
            "ok": verdict.ok,
            "status": verdict.status,
            "exit_code": verdict.exit_code,
            "origin": verdict.origin ?? NSNull(),
            "tree_size": verdict.tree_size.map { NSNumber(value: $0) } ?? NSNull(),
            "root": verdict.root ?? NSNull(),
            "cosignatures": verdict.cosignatures,
            "verified": verdict.verified,
            "legacy": verdict.legacy,
            "log_verified": verdict.log_verified,
            "message": verdict.message,
        ]
        if let bundle {
            details["merkle_verified"] = bundle.merkleVerified
            details["receipt_verified"] = bundle.receiptVerified
            details["tsa_status"] = bundle.tsaStatus
        }
        return d2Payload(
            ok: verdict.ok,
            status: verdict.status,
            exitCode: verdict.exit_code,
            message: verdict.message,
            details: details
        )
    }

    // ------------------------------------------------------------------
    // verify_evidence_pack
    // ------------------------------------------------------------------

    /// Verify an Auditor Evidence Pack with its Ed25519 retention seal.
    /// Fail-closed: without trusted keys the pack cannot be authenticated
    /// and the result is FAIL/UNVERIFIED with a non-zero exit code, never
    /// ok=true / 0.
    public static func runVerifyEvidencePack(config: ServerConfig, args: [String: Any]?) throws -> ToolResult {
        let packDir = try requiredString(args, "pack_dir", "verify_evidence_pack requires pack_dir (string)")
        let policyFile = try optionalString(args, "policy_file", "verify_evidence_pack")
        let trustKeysDir = try optionalString(args, "trust_keys_dir", "verify_evidence_pack")
        let allowUnverified = boolFlag(args, "allow_unverified")

        let sources = PolicySources.build(
            config: config,
            policyFile: policyFile,
            witnessKeysDir: nil,
            trustKeysDir: trustKeysDir
        )

        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        let dirExists = fm.fileExists(atPath: packDir, isDirectory: &isDirectory) && isDirectory.boolValue
        let isFile = fm.fileExists(atPath: packDir) && !dirExists

        // Locate the manifest: manifest.json / evidence-pack.json inside a
        // directory, or the given path itself.
        let manifestPath: String
        if dirExists {
            var found: String?
            for name in ["manifest.json", "evidence-pack.json"] {
                let candidate = (packDir as NSString).appendingPathComponent(name)
                if fm.fileExists(atPath: candidate) {
                    found = candidate
                    break
                }
            }
            guard let found else {
                return evFail(D2NoteQuorum.exitRead, ["manifest.json not found in evidence pack directory"])
            }
            manifestPath = found
        } else if isFile {
            manifestPath = packDir
        } else {
            return evFail(D2NoteQuorum.exitRead, ["evidence pack not readable: \(packDir)"])
        }

        guard let rawData = try? Data(contentsOf: URL(fileURLWithPath: manifestPath)) else {
            return evFail(D2NoteQuorum.exitRead, ["read manifest: not readable"])
        }

        var parsed: EvidencePack.ParsedDocument
        do {
            parsed = try EvidencePack.parseDocument(rawData)
        } catch {
            return evFail(D2NoteQuorum.exitFormat, [error.localizedDescription])
        }

        // A separate retentionSeal.json in the pack directory takes priority
        // over any seal embedded in the wrapper document. The seal signs the
        // EXACT manifest bytes, so manifestCanon is carried over unchanged.
        var seal = parsed.seal
        if dirExists {
            let sealPath = (packDir as NSString).appendingPathComponent("retentionSeal.json")
            if fm.fileExists(atPath: sealPath),
               let sealData = try? Data(contentsOf: URL(fileURLWithPath: sealPath)) {
                guard let sealObject = (try? JSONSerialization.jsonObject(with: sealData)) as? [String: Any] else {
                    return evFail(D2NoteQuorum.exitFormat, ["invalid retentionSeal.json: must be a JSON object"])
                }
                seal = sealObject
                parsed = EvidencePack.ParsedDocument(
                    manifest: parsed.manifest,
                    seal: sealObject,
                    manifestCanon: parsed.manifestCanon
                )
            }
        }

        let verdict = EvidencePack.verifyEvidencePackStrict(
            parsed.manifest,
            seal,
            parsed.manifestCanon,
            sources.trustedReceiptKeys,
            allowUnverified
        )

        let message = evMessage(verdict)
        let details: [String: Any] = [
            "ok": verdict.ok,
            "status": verdict.status ?? NSNull(),
            "exitCode": verdict.exitCode,
            "systemId": verdict.systemId,
            "systemVersion": verdict.systemVersion,
            "retentionClass": verdict.retentionClass,
            "complianceCount": verdict.complianceCount,
            "envelopeCount": verdict.envelopeCount,
            "testReportCount": verdict.testReportCount,
            "outOfEnvelopeCount": verdict.outOfEnvelopeCount,
            "retentionSealReceiptId": verdict.retentionSealReceiptId,
            "warnings": verdict.warnings,
            "errors": verdict.errors,
        ]
        let payload: [String: Any] = [
            "ok": verdict.ok,
            "status": verdict.status ?? "FAIL",
            "exit_code": verdict.exitCode,
            "message": message,
            "details": details,
        ]
        return ToolResult(text: encode(payload), isParamError: false)
    }

    private static func evMessage(_ verdict: EvidencePackVerdict) -> String {
        if verdict.ok {
            return "OK: evidence pack verified (\(verdict.systemId)@\(verdict.systemVersion))"
        }
        let joined = verdict.errors.isEmpty ? "verification failed" : verdict.errors.joined(separator: "; ")
        return verdict.status == "UNVERIFIED" ? joined : "FAIL: \(joined)"
    }

    // ------------------------------------------------------------------
    // explain_verdict
    // ------------------------------------------------------------------

    /// Translate an exit code or status into human-readable language.
    public static func runExplainVerdict(args: [String: Any]?) throws -> ToolResult {
        var status: String?
        if let raw = args?["status"], !(raw is NSNull) {
            guard let value = raw as? String else {
                throw ToolParamError("explain_verdict: status must be a string")
            }
            status = value
        }

        var exitCode: Int?
        if let raw = args?["exit_code"], !(raw is NSNull) {
            guard let number = raw as? NSNumber, number.doubleValue == number.doubleValue.rounded(.down),
                  number.doubleValue >= -2_147_483_648, number.doubleValue <= 2_147_483_647 else {
                throw ToolParamError("explain_verdict: exit_code must be an integer")
            }
            exitCode = number.intValue
        }

        if status == nil && exitCode == nil {
            throw ToolParamError("explain_verdict requires exit_code or status")
        }

        if let status, !status.isEmpty {
            return ToolResult(text: explainStatus(status, exitCode), isParamError: false)
        }
        guard let exitCode else {
            return ToolResult(text: "Unknown status: (empty)", isParamError: false)
        }
        return ToolResult(text: explainExitCode(exitCode), isParamError: false)
    }

    private static func explainStatus(_ status: String, _ exitCode: Int?) -> String {
        switch status {
        case "OK":
            return "OK: verification succeeded. The D2/C2SP checkpoint is signed and verified against trusted keys."
        case "UNVERIFIED":
            return "UNVERIFIED: no trusted keys available, or --allow-unverified was used without full verification. Never treated as OK/0 without trusted keys."
        case "FAIL":
            let code = exitCode.map(String.init) ?? "unknown"
            return "FAIL: verification failed (exit code \(code)). See error details."
        case "WARNING":
            return "WARNING: legacy status, replaced by UNVERIFIED in the current version."
        default:
            return "Unknown status: \(status)"
        }
    }

    private static func explainExitCode(_ code: Int) -> String {
        switch code {
        case 0:
            return "OK (0): verification succeeded; the checkpoint is valid and signed."
        case 2:
            return "Usage error (2): invalid command line arguments."
        case 3:
            return "Read error (3): a bundle file or directory could not be read."
        case 4:
            return "Format error (4): checkpoint.note, checkpoint.json, root.bin, or non-canonical base64."
        case 10:
            return "Cryptographic/integrity error (10): invalid log signature, root mismatch, or invalid retention seal."
        case 17:
            return "Insufficient quorum / missing trust keys (17): fewer than 2 verified cosignatures, same operator, fail-open with provided keys, or no trusted keys (legacy). Never OK/0 without trusted keys."
        case 18:
            return "Policy violation (18): LogVkey declared but log signature missing; retention seal not trusted by policy."
        default:
            return "Unknown exit code: \(code)"
        }
    }
}
