import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import COpenSSL
#endif

public struct BundleVerification {
    public let merkleVerified: Bool
    public let receiptVerified: Bool
    public let tsaStatus: String
}

public enum D2NoteBundle {
    public static let receiptV12Domain = Array("nexus-acp/receipt/v1.2\0".utf8)

    public static func sha256(_ bytes: [UInt8]) -> [UInt8] {
        #if canImport(CryptoKit)
        return Array(SHA256.hash(data: Data(bytes)))
        #else
        var digest = [UInt8](repeating: 0, count: 32)
        var outLen: UInt32 = 0
        _ = bytes.withUnsafeBytes { ptr in
            EVP_Digest(ptr.baseAddress, bytes.count, &digest, &outLen, EVP_sha256(), nil)
        }
        return digest
        #endif
    }

    public static func isLowercaseHex(_ s: String) -> Bool {
        s.unicodeScalars.allSatisfy { ($0.value >= 48 && $0.value <= 57) || ($0.value >= 97 && $0.value <= 102) }
    }

    public static func merkleLeafHash(_ leaf: [UInt8]) -> [UInt8] {
        var buf = [UInt8](repeating: 0x00, count: 1 + leaf.count)
        for i in 0..<leaf.count { buf[i + 1] = leaf[i] }
        return sha256(buf)
    }

    public static func merkleNodeHash(_ left: [UInt8], _ right: [UInt8]) -> [UInt8] {
        var buf = [UInt8](repeating: 0x01, count: 1 + left.count + right.count)
        for i in 0..<left.count { buf[1 + i] = left[i] }
        for i in 0..<right.count { buf[1 + left.count + i] = right[i] }
        return sha256(buf)
    }

    public static func verifyInclusionRfc9162(
        leaf: [UInt8],
        leafIndex: UInt64,
        treeSize: UInt64,
        proof: [[UInt8]],
        expectedRoot: [UInt8]
    ) -> Bool {
        guard treeSize > 0, leafIndex < treeSize, expectedRoot.count == 32 else { return false }
        var fn = leafIndex
        var sn = treeSize - 1
        var r = merkleLeafHash(leaf)
        for p in proof {
            if sn == 0 { return false }
            if (fn & 1) == 1 || fn == sn {
                r = merkleNodeHash(p, r)
                while fn != 0 && (fn & 1) == 0 {
                    fn >>= 1
                    sn >>= 1
                }
            } else {
                r = merkleNodeHash(r, p)
            }
            fn >>= 1
            sn >>= 1
        }
        return sn == 0 && r == expectedRoot
    }

    public static func parseInclusionProof(_ raw: String) throws -> [[UInt8]] {
        let normalized = raw.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var proof: [[UInt8]] = []
        for line in normalized.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            guard trimmed.count == 64, isLowercaseHex(trimmed) else {
                throw D2NoteError.message("inclusion-proof.txt contains non-64-char lowercase hex sibling")
            }
            proof.append(try D2NoteCrypto.decodeHex(trimmed))
        }
        return proof
    }

    private static func rebuildLeaf(alg: String, kid: String, payloadSha256: String, pubHex: String, sigHex: String, recCanon: [UInt8]) -> [UInt8] {
        var out = Array("{\"alg\":\"\(alg)\",\"kid\":\"\(kid)\",\"payloadSha256\":\"\(payloadSha256)\",\"publicKeyHex\":\"\(pubHex)\",\"receipt\":".utf8)
        out.append(contentsOf: recCanon)
        out.append(contentsOf: Array(",\"signatureHex\":\"\(sigHex)\"}".utf8))
        return out
    }

    public static func verifyBundleArtifacts(
        bundleDir: String,
        leafIndex: UInt64,
        treeSize: UInt64,
        root: [UInt8],
        trustedKeys: [[UInt8]] = []
    ) -> (result: BundleVerification?, exitCode: Int, error: String?) {
        let fm = FileManager.default
        let envPath = (bundleDir as NSString).appendingPathComponent("receipt.envelope.json")
        let recPath = (bundleDir as NSString).appendingPathComponent("receipt.canonical.json")
        let leafPath = (bundleDir as NSString).appendingPathComponent("receipt.leaf.canonical.json")
        let proofPath = (bundleDir as NSString).appendingPathComponent("inclusion-proof.txt")

        let hasEnv = fm.fileExists(atPath: envPath)
        let hasRec = fm.fileExists(atPath: recPath)
        let hasLeaf = fm.fileExists(atPath: leafPath)
        let hasProof = fm.fileExists(atPath: proofPath)
        var merkleVerified = false
        var receiptVerified = false
        var rebuiltLeaf: [UInt8]?

        if hasEnv || hasRec {
            guard hasEnv && hasRec else {
                return (nil, D2NoteQuorum.exitFormat, "bundle must contain both receipt.envelope.json and receipt.canonical.json")
            }
            guard let envData = try? Data(contentsOf: URL(fileURLWithPath: envPath)),
                  let recData = try? Data(contentsOf: URL(fileURLWithPath: recPath)) else {
                return (nil, D2NoteQuorum.exitRead, "receipt files not readable")
            }
            guard let obj = try? JSONSerialization.jsonObject(with: envData) as? [String: Any],
                  let alg = obj["alg"] as? String,
                  let kid = obj["kid"] as? String,
                  let payloadSha256 = obj["payloadSha256"] as? String,
                  let pubHex = obj["publicKeyHex"] as? String,
                  let sigHex = obj["signatureHex"] as? String else {
                return (nil, D2NoteQuorum.exitFormat, "receipt.envelope.json invalid JSON or missing fields")
            }
            guard alg == "Ed25519" else {
                return (nil, D2NoteQuorum.exitFormat, "receipt.envelope.json alg must be Ed25519")
            }
            guard kid.count == 16 && isLowercaseHex(kid),
                  payloadSha256.count == 64 && isLowercaseHex(payloadSha256),
                  pubHex.count == 64 && isLowercaseHex(pubHex),
                  sigHex.count == 128 && isLowercaseHex(sigHex) else {
                return (nil, D2NoteQuorum.exitFormat, "receipt.envelope.json fields must be lowercase hex of expected lengths")
            }
            let recBytes = [UInt8](recData)
            let actualHash = D2NoteCrypto.bytesToHex(sha256(recBytes))
            guard actualHash == payloadSha256 else {
                return (nil, D2NoteQuorum.exitCrypto, "receipt.canonical.json hash differs from envelope payloadSha256")
            }
            guard let pubKey = try? D2NoteCrypto.decodeHex(pubHex), pubKey.count == 32, !D2NoteCrypto.isZeroKey(pubKey) else {
                return (nil, D2NoteQuorum.exitCrypto, "receipt.envelope.json publicKeyHex is invalid or all-zero")
            }
            guard !trustedKeys.isEmpty else {
                return (nil, D2NoteQuorum.exitPolicy, "receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)")
            }
            guard trustedKeys.contains(where: { $0 == pubKey }) else {
                return (nil, D2NoteQuorum.exitPolicy, "receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys")
            }
            let expectedKid = D2NoteCrypto.bytesToHex(Array(sha256(pubKey).prefix(8)))
            guard expectedKid == kid else {
                return (nil, D2NoteQuorum.exitCrypto, "receipt.envelope.json kid differs from SHA-256(publicKey)[:8]")
            }
            guard let sig = try? D2NoteCrypto.decodeHex(sigHex), sig.count == 64 else {
                return (nil, D2NoteQuorum.exitCrypto, "receipt.envelope.json signatureHex invalid")
            }
            var msg = receiptV12Domain
            msg.append(contentsOf: recBytes)
            let ok = (try? D2NoteCrypto.verifyEd25519(witnessId: "receipt:\(kid)", signature: sig, message: msg, publicKey: pubKey)) ?? false
            guard ok else {
                return (nil, D2NoteQuorum.exitCrypto, "receipt Ed25519 signature invalid")
            }
            rebuiltLeaf = rebuildLeaf(alg: alg, kid: kid, payloadSha256: payloadSha256, pubHex: pubHex, sigHex: sigHex, recCanon: recBytes)
            receiptVerified = true
        }

        if hasLeaf || hasProof {
            guard hasProof else {
                return (nil, D2NoteQuorum.exitFormat, "bundle has receipt.leaf.canonical.json without inclusion-proof.txt")
            }
            let leafBytes: [UInt8]
            if hasLeaf {
                guard let lData = try? Data(contentsOf: URL(fileURLWithPath: leafPath)) else {
                    return (nil, D2NoteQuorum.exitRead, "receipt.leaf.canonical.json not readable")
                }
                leafBytes = [UInt8](lData)
                if let rebuiltLeaf, rebuiltLeaf != leafBytes {
                    return (nil, D2NoteQuorum.exitCrypto, "rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json")
                }
            } else if let rebuiltLeaf {
                leafBytes = rebuiltLeaf
            } else {
                return (nil, D2NoteQuorum.exitFormat, "bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope")
            }
            guard let proofRaw = try? String(contentsOfFile: proofPath, encoding: .utf8) else {
                return (nil, D2NoteQuorum.exitRead, "inclusion-proof.txt not readable")
            }
            let proof: [[UInt8]]
            do {
                proof = try parseInclusionProof(proofRaw)
            } catch {
                return (nil, D2NoteQuorum.exitFormat, error.localizedDescription)
            }
            guard verifyInclusionRfc9162(leaf: leafBytes, leafIndex: leafIndex, treeSize: treeSize, proof: proof, expectedRoot: root) else {
                return (nil, D2NoteQuorum.exitCrypto, "Merkle inclusion proof verification failed")
            }
            merkleVerified = true
        }

        let tsaCheck = D2NoteTsa.verifyBundleTsaTokens(bundleDir: bundleDir, expectedData: root)
        if let err = tsaCheck.error {
            return (nil, tsaCheck.exitCode, err)
        }
        let tsaStatus = tsaCheck.status
        return (BundleVerification(merkleVerified: merkleVerified, receiptVerified: receiptVerified, tsaStatus: tsaStatus), 0, nil)
    }
}
