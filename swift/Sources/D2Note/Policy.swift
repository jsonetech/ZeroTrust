import Foundation

public struct LogVkey {
    public let origin: String
    public let keyId: [UInt8]
    public let publicKey: [UInt8]

    /// Explicit public init: the synthesized memberwise initializer is
    /// internal, so callers in other modules cannot construct one.
    public init(origin: String, keyId: [UInt8], publicKey: [UInt8]) {
        self.origin = origin
        self.keyId = keyId
        self.publicKey = publicKey
    }
}

public struct WitnessPolicy {
    public let name: String
    public let operatorId: String
    public let publicKey: [UInt8]

    /// Explicit public init: the synthesized memberwise initializer is
    /// internal, so callers in other modules cannot construct one.
    public init(name: String, operatorId: String, publicKey: [UInt8]) {
        self.name = name
        self.operatorId = operatorId
        self.publicKey = publicKey
    }
}

public final class Policy {
    public var logVkeys: [LogVkey] = []
    public var witnesses: [WitnessPolicy] = []
    public var receiptKeys: [[UInt8]] = []

    public init() {}

    public func logVkeyForOrigin(_ origin: String) -> LogVkey? {
        logVkeys.first { $0.origin == origin }
    }

    public func operatorForWitness(_ wid: String) -> String {
        witnesses.first { $0.name == wid }?.operatorId ?? ""
    }

    public func witnessPublicKey(_ wid: String) -> [UInt8]? {
        witnesses.first { $0.name == wid }?.publicKey
    }

    public func trustedReceiptKeys() -> [[UInt8]] {
        var out: [[UInt8]] = []
        var seen: Set<String> = []
        func add(_ pk: [UInt8]) {
            guard pk.count == 32, !D2NoteCrypto.isZeroKey(pk) else { return }
            let hex = D2NoteCrypto.bytesToHex(pk)
            guard !seen.contains(hex) else { return }
            seen.insert(hex)
            out.append(pk)
        }
        for k in receiptKeys { add(k) }
        for lg in logVkeys { add(lg.publicKey) }
        for w in witnesses { add(w.publicKey) }
        return out
    }

    public static func parseJSON(_ data: Data) throws -> Policy {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw D2NoteError.message("policy JSON invalid")
        }
        let p = Policy()
        if let logs = obj["logs"] as? [[String: Any]] {
            var seenLogs = Set<String>()
            for lg in logs {
                guard let origin = lg["origin"] as? String,
                      let keyIdStr = lg["key_id"] as? String,
                      let pubStr = lg["public_key"] as? String,
                      !origin.isEmpty else {
                    throw D2NoteError.message("invalid log entry in policy")
                }
                if seenLogs.contains(origin) {
                    throw D2NoteError.message("duplicate log origin: \(origin)")
                }
                seenLogs.insert(origin)
                let pk = try D2NoteCrypto.decodePublicKey32(pubStr)
                guard !D2NoteCrypto.isZeroKey(pk) else {
                    throw D2NoteError.message("log public_key for \(origin) must not be all zeros")
                }
                let keyId = try D2NoteCrypto.decodeHex(keyIdStr)
                guard keyId.count == 4 else {
                    throw D2NoteError.message("log key_id for \(origin) must be 4 hex bytes")
                }
                let expectedKid = D2NoteCrypto.deriveKeyId(name: origin, typ: D2NoteCrypto.payloadTypeLog, publicKey: pk)
                guard D2NoteCrypto.keyIdEqual(keyId, expectedKid) else {
                    throw D2NoteError.message("log key_id for \(origin) does not match public_key")
                }
                p.logVkeys.append(LogVkey(origin: origin, keyId: keyId, publicKey: pk))
            }
        }
        if let wits = obj["witnesses"] as? [[String: Any]] {
            var seenNames = Set<String>()
            var seenKeys = Set<String>()
            for w in wits {
                guard let name = w["name"] as? String,
                      let op = w["operator"] as? String,
                      let vkey = w["vkey"] as? String,
                      !name.isEmpty else {
                    throw D2NoteError.message("invalid witness entry in policy")
                }
                if seenNames.contains(name) {
                    throw D2NoteError.message("duplicate witness name: \(name)")
                }
                seenNames.insert(name)
                let pk = try D2NoteCrypto.decodeWitnessPublicKey(vkey)
                guard !D2NoteCrypto.isZeroKey(pk) else {
                    throw D2NoteError.message("witness vkey for \(name) must not be all zeros")
                }
                let pkHex = D2NoteCrypto.bytesToHex(pk)
                if seenKeys.contains(pkHex) {
                    throw D2NoteError.message("duplicate witness public key for \(name)")
                }
                seenKeys.insert(pkHex)
                p.witnesses.append(WitnessPolicy(name: name, operatorId: op, publicKey: pk))
            }
        }
        if let rks = obj["receipt_keys"] as? [String] {
            for raw in rks {
                let pk = try D2NoteCrypto.decodePublicKey32(raw)
                guard !D2NoteCrypto.isZeroKey(pk) else {
                    throw D2NoteError.message("invalid receipt_keys entry: zero key")
                }
                p.receiptKeys.append(pk)
            }
        }
        return p
    }

    public static func load(path: String) throws -> Policy {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        return try parseJSON(data)
    }

    public static func readWitnessKeysDir(_ dir: String) throws -> [String: [UInt8]] {
        let fm = FileManager.default
        let items = try fm.contentsOfDirectory(atPath: dir)
        var keys: [String: [UInt8]] = [:]
        for item in items where item.hasSuffix(".hex") {
            let wid = String(item.dropLast(4))
            let full = (dir as NSString).appendingPathComponent(item)
            if let str = try? String(contentsOfFile: full, encoding: .utf8) {
                let clean = str.replacingOccurrences(of: "\r\n", with: "")
                    .replacingOccurrences(of: "\r", with: "")
                    .replacingOccurrences(of: "\n", with: "")
                    .trimmingCharacters(in: .whitespaces)
                if let pk = try? D2NoteCrypto.decodeWitnessPublicKey(clean) {
                    keys[wid] = pk
                }
            }
        }
        return keys
    }

    public static func mergeWitnessKeys(_ policy: Policy?, _ keys: [String: [UInt8]]) -> Policy? {
        if keys.isEmpty { return policy }
        let merged = Policy()
        if let policy {
            merged.logVkeys = policy.logVkeys
            merged.witnesses = policy.witnesses
        }
        let existing = Set(merged.witnesses.map(\.name))
        for (wid, pk) in keys where !existing.contains(wid) {
            merged.witnesses.append(WitnessPolicy(name: wid, operatorId: wid, publicKey: pk))
        }
        return merged
    }
}
