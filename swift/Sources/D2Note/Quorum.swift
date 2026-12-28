import Foundation

public struct VerdictOutput: Encodable {
    public let ok: Bool
    public let status: String
    public let exit_code: Int
    public let origin: String?
    public let tree_size: UInt64?
    public let root: String?
    public let cosignatures: Int
    public let verified: Int
    public let legacy: Bool
    public let log_verified: Bool
    public let merkle_verified: Bool
    public let receipt_verified: Bool
    public let tsa_status: String?
    public let message: String

    public init(
        ok: Bool,
        status: String,
        exit_code: Int,
        origin: String?,
        tree_size: UInt64?,
        root: String?,
        cosignatures: Int,
        verified: Int,
        legacy: Bool,
        log_verified: Bool,
        merkle_verified: Bool = false,
        receipt_verified: Bool = false,
        tsa_status: String? = nil,
        message: String
    ) {
        self.ok = ok
        self.status = status
        self.exit_code = exit_code
        self.origin = origin
        self.tree_size = tree_size
        self.root = root
        self.cosignatures = cosignatures
        self.verified = verified
        self.legacy = legacy
        self.log_verified = log_verified
        self.merkle_verified = merkle_verified
        self.receipt_verified = receipt_verified
        self.tsa_status = tsa_status
        self.message = message
    }
}

public enum D2NoteQuorum {
    public static let exitOk = 0
    public static let exitUsage = 2
    public static let exitRead = 3
    public static let exitFormat = 4
    public static let exitCrypto = 10
    public static let exitQuorum = 17
    public static let exitPolicy = 18

    public static func verify(note: CheckpointNote, policy: Policy?, logSignatureVerified: Bool, keysProvided: Bool, allowUnverified: Bool = false) -> VerdictOutput {
        let cosigs = note.distinctCosignatures()
        let verified = note.verifiedCosignatures()
        let rootHex = D2NoteCrypto.bytesToHex(note.root)

        if let policy, policy.logVkeyForOrigin(note.origin) != nil, !logSignatureVerified {
            return VerdictOutput(ok: false, status: "FAIL", exit_code: exitPolicy, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "log checkpoint signature required but not verified")
        }
        if cosigs >= 2 && verified == 0 && keysProvided {
            return VerdictOutput(ok: false, status: "FAIL", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)")
        }
        if cosigs >= 2 && verified >= 2 {
            return VerdictOutput(ok: true, status: "OK", exit_code: exitOk, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "OK: checkpoint.note binds tree_size \(note.treeSize) and root \(rootHex) (\(verified) cosignatures verified offline)")
        }
        if cosigs >= 2 && verified == 0 {
            if allowUnverified {
                return VerdictOutput(ok: false, status: "UNVERIFIED", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "UNVERIFIED: witness-keys absent: \(cosigs) cosignatures present, none verified (--allow-unverified)")
            }
            return VerdictOutput(ok: false, status: "FAIL", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "trust keys required: at least 2 witness cosignatures must verify with witness-keys or --policy keys (witness-keys absent)")
        }
        if cosigs >= 2 && verified >= 1 {
            return VerdictOutput(ok: false, status: "FAIL", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "at least 2 witness cosignatures must verify with witness-keys, verified \(verified)")
        }
        if cosigs < 2 {
            if !keysProvided && allowUnverified {
                return VerdictOutput(ok: false, status: "UNVERIFIED", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "UNVERIFIED: witness-keys absent: \(cosigs) cosignatures present, none verified (--allow-unverified)")
            }
            if !keysProvided {
                return VerdictOutput(ok: false, status: "FAIL", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "trust keys required: provide witness-keys or --policy keys to verify checkpoint.note")
            }
            return VerdictOutput(ok: false, status: "FAIL", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "checkpoint.note needs at least 2 witness cosignatures, found \(cosigs)")
        }
        return VerdictOutput(ok: false, status: "FAIL", exit_code: exitQuorum, origin: note.origin, tree_size: note.treeSize, root: rootHex, cosignatures: cosigs, verified: verified, legacy: false, log_verified: logSignatureVerified, message: "checkpoint.note verification failed")
    }

    public static func classifyError(_ msg: String) -> Int {
        if msg.contains("log checkpoint signature required") || msg.contains("log signature required but no log key") {
            return exitPolicy
        }
        if msg.contains("log signature invalid") || msg.contains("key_id mismatch") || msg.contains("root differs") {
            return exitCrypto
        }
        if msg.contains("at least 2 witness cosignatures") || msg.contains("needs at least 2 witness cosignatures") {
            return exitQuorum
        }
        if msg.contains("invalid D2 signature line") || msg.contains("blank line") ||
            msg.contains("not base64") || msg.contains("does not match origin") ||
            msg.contains("payload length not supported") || msg.contains("witness_id") ||
            msg.contains("requires a blank line") || msg.contains("truncated") {
            return exitFormat
        }
        return exitQuorum
    }
}
