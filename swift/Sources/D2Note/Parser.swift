import Foundation

public struct Cosignature {
    public let witnessId: String
    public let type: UInt8
    public let keyId: [UInt8]?
    public let timestamp: [UInt8]?
    public let signature: [UInt8]
    public let payload: [UInt8]
    public let verified: Bool
}

public final class CheckpointNote {
    public var origin = ""
    public var treeSize: UInt64 = 0
    public var root: [UInt8] = []
    public var canonicalText: [UInt8] = []
    public var logSignatureVerified = false
    public var cosignatures: [Cosignature] = []
    public var isLegacy = false
    public var operatorsDistinctCount = 0
    public var verifiedOperatorsCount = 0

    public func distinctCosignatures() -> Int {
        if operatorsDistinctCount > 0 || cosignatures.isEmpty { return operatorsDistinctCount }
        return Set(cosignatures.filter { $0.type == D2NoteCrypto.payloadTypeEd25519 || $0.type == D2NoteCrypto.payloadTypeMlDsa44 }.map(\.witnessId)).count
    }

    public func verifiedCosignatures() -> Int {
        verifiedOperatorsCount
    }
}

public enum D2NoteParser {
    public static func normalizeLineEndings(_ text: String) -> String {
        text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
    }

    public static func splitNoteLines(_ text: String) -> [String] {
        let norm = normalizeLineEndings(text)
        var lines = norm.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        if let last = lines.last, last.isEmpty {
            lines.removeLast()
        }
        return lines
    }

    public static func parseNoteD2(_ text: String) throws -> CheckpointNote {
        let lines = splitNoteLines(text)
        guard lines.count >= 3 else {
            throw D2NoteError.message("checkpoint.note is truncated")
        }

        let origin = lines[0]
        let treeSizeStr = lines[1]
        let rootB64 = lines[2]

        let note = CheckpointNote()
        if origin.hasPrefix("nexus-zt.tlog/v1/") {
            note.isLegacy = true
            note.origin = origin
            return note
        }
        note.origin = origin

        guard !treeSizeStr.isEmpty else {
            throw D2NoteError.message("checkpoint.note tree_size is empty")
        }
        guard treeSizeStr.allSatisfy({ $0 >= "0" && $0 <= "9" }) else {
            throw D2NoteError.message("checkpoint.note tree_size is not a decimal u64")
        }
        if treeSizeStr.count > 1 && treeSizeStr.hasPrefix("0") {
            throw D2NoteError.message("checkpoint.note tree_size has leading zeros")
        }
        guard let treeSize = UInt64(treeSizeStr) else {
            throw D2NoteError.message("checkpoint.note tree_size overflows u64")
        }
        note.treeSize = treeSize

        let rootBytes = try D2NoteCrypto.decodeBase64Strict(rootB64)
        guard rootBytes.count == 32 else {
            throw D2NoteError.message("checkpoint.note root_b64 does not decode to 32 bytes")
        }
        note.root = rootBytes
        note.canonicalText = Array("\(origin)\n\(treeSizeStr)\n\(rootB64)\n".utf8)
        return note
    }

    public static func processSignatures(note: CheckpointNote, sigLines: [String], policy: Policy?) throws {
        if sigLines.isEmpty { return }
        guard sigLines[0].trimmingCharacters(in: .whitespaces).isEmpty else {
            throw D2NoteError.message("checkpoint.note requires a blank line before the signature lines")
        }

        var seenWitnesses = Set<String>()
        var seenOperators = Set<String>()
        var verifiedOperators = Set<String>()
        var seenLogSig = false

        for i in 1..<sigLines.count {
            let line = sigLines[i]
            if line.isEmpty {
                throw D2NoteError.message("blank line inside signature section")
            }
            guard line.hasPrefix("\(D2NoteCrypto.emDash) ") else {
                throw D2NoteError.message("invalid D2 signature line '\(line)'")
            }

            let rest = String(line.dropFirst(2))
            guard let spaceIdx = rest.firstIndex(of: " ") else {
                throw D2NoteError.message("invalid D2 signature line '\(line)'")
            }
            let wid = String(rest[..<spaceIdx])
            let b64 = String(rest[rest.index(after: spaceIdx)...])
            try D2NoteCrypto.validateWitnessId(wid)

            let payload: [UInt8]
            do {
                payload = try D2NoteCrypto.decodeBase64Strict(b64)
            } catch {
                throw D2NoteError.message("signature payload of \(wid) is not base64: \(error.localizedDescription)")
            }

            let typ = try D2NoteCrypto.classifyPayload(payload)
            if typ == D2NoteCrypto.payloadTypeLog {
                guard wid == note.origin else {
                    throw D2NoteError.message("log signature witness_id does not match origin")
                }
                if seenLogSig { continue }
                seenLogSig = true

                let keyId = Array(payload[0..<4])
                let sig = Array(payload[4..<68])
                if let policy {
                    guard let logVkey = policy.logVkeyForOrigin(note.origin) else {
                        throw D2NoteError.message("log signature required but no log key declared in policy for origin \(note.origin)")
                    }
                    let expectedKid = D2NoteCrypto.deriveKeyId(name: wid, typ: typ, publicKey: logVkey.publicKey)
                    guard D2NoteCrypto.keyIdEqual(keyId, expectedKid) else {
                        throw D2NoteError.message("log signature key_id mismatch for origin \(note.origin)")
                    }
                    let ok = try D2NoteCrypto.verifyEd25519(witnessId: wid, signature: sig, message: note.canonicalText, publicKey: logVkey.publicKey)
                    guard ok else {
                        throw D2NoteError.message("log signature invalid for origin \(note.origin)")
                    }
                    note.logSignatureVerified = true
                }
            } else if typ == D2NoteCrypto.payloadTypeEd25519 {
                if seenWitnesses.contains(wid) { continue }
                seenWitnesses.insert(wid)
                let declaredOp = policy?.operatorForWitness(wid) ?? ""
                let op = declaredOp.isEmpty ? wid : declaredOp
                seenOperators.insert(op)

                let keyId = Array(payload[0..<4])
                let tsBytes = Array(payload[4..<12])
                let ts = D2NoteCrypto.readUInt64BE(payload, offset: 4)
                let sig = Array(payload[12..<76])
                let msg = D2NoteCrypto.buildCosignatureMessage(timestamp: ts, canonicalText: note.canonicalText)

                var verified = false
                if let pk = policy?.witnessPublicKey(wid) {
                    let expectedKid = D2NoteCrypto.deriveKeyId(name: wid, typ: typ, publicKey: pk)
                    guard D2NoteCrypto.keyIdEqual(keyId, expectedKid) else {
                        throw D2NoteError.message("cosignature key_id mismatch for \(wid)")
                    }
                    verified = try D2NoteCrypto.verifyEd25519(witnessId: wid, signature: sig, message: msg, publicKey: pk)
                }
                if verified { verifiedOperators.insert(op) }
                note.cosignatures.append(Cosignature(witnessId: wid, type: typ, keyId: keyId, timestamp: tsBytes, signature: sig, payload: payload, verified: verified))
            } else if typ == D2NoteCrypto.payloadTypeMlDsa44 {
                if seenWitnesses.contains(wid) { continue }
                seenWitnesses.insert(wid)
                let declaredOp = policy?.operatorForWitness(wid) ?? ""
                let op = declaredOp.isEmpty ? wid : declaredOp
                seenOperators.insert(op)

                let keyId = Array(payload[0..<4])
                let tsBytes = Array(payload[4..<12])
                let ts = D2NoteCrypto.readUInt64BE(payload, offset: 4)
                let sig = Array(payload[12..<(12 + D2NoteCrypto.mldsa44SigSize)])
                let msg = D2NoteCrypto.buildCosignatureMessage(timestamp: ts, canonicalText: note.canonicalText)

                var verified = false
                if let pk = policy?.witnessPublicKey(wid) {
                    let expectedKid = D2NoteCrypto.deriveKeyId(name: wid, typ: typ, publicKey: pk)
                    guard D2NoteCrypto.keyIdEqual(keyId, expectedKid) else {
                        throw D2NoteError.message("cosignature key_id mismatch for \(wid)")
                    }
                    verified = try D2NoteCrypto.verifyMlDsa44(witnessId: wid, signature: sig, message: msg, publicKey: pk)
                }
                if verified { verifiedOperators.insert(op) }
                note.cosignatures.append(Cosignature(witnessId: wid, type: typ, keyId: keyId, timestamp: tsBytes, signature: sig, payload: payload, verified: verified))
            }
        }

        note.operatorsDistinctCount = seenOperators.count
        note.verifiedOperatorsCount = verifiedOperators.count
    }
}
