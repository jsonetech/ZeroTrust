// SPDX-License-Identifier: Apache-2.0
import CSodiumFixtures
import D2Note
import Foundation

/// Deterministic-key fixtures mirroring the C/Java/TypeScript/Python MCP
/// server tests: witness key pairs are derived from SHA-256 of fixed
/// labels (libsodium seeded keypair), and all cosignatures / retention
/// seals are real Ed25519 signatures.
enum Fixtures {
    static let origin = "zt-checkpoint-log/v1"
    static let legacyOrigin = "nexus-zt.tlog/v1/legacy"
    static let fixTs: UInt64 = 1_700_000_000

    /// hex "0123456789abcdef" repeated 4 times.
    static let rootBin: [UInt8] = (0..<32).map {
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF][$0 % 8]
    }
    static let rootHex = D2NoteCrypto.bytesToHex(rootBin)
    static let rootB64 = Data(rootBin).base64EncodedString()

    static let privW1 = D2NoteCrypto.sha256(Array("test-witness-w1".utf8))
    static let privW2 = D2NoteCrypto.sha256(Array("test-witness-w2".utf8))
    static let pubW1 = seedKeyPair(privW1).pk
    static let pubW2 = seedKeyPair(privW2).pk
    static let pubW1Hex = D2NoteCrypto.bytesToHex(pubW1)
    static let pubW2Hex = D2NoteCrypto.bytesToHex(pubW2)

    private static let sodiumInited: Void = {
        precondition(sodium_init() >= 0, "cannot initialize libsodium")
    }()

    // ------------------------------------------------------------------
    // Ed25519 signing (test-only; the server itself never signs).
    // ------------------------------------------------------------------

    static func seedKeyPair(_ seed: [UInt8]) -> (pk: [UInt8], sk: [UInt8]) {
        _ = sodiumInited
        var pk = [UInt8](repeating: 0, count: 32)
        var sk = [UInt8](repeating: 0, count: 64)
        let rc = seed.withUnsafeBufferPointer { seedBuf in
            pk.withUnsafeMutableBufferPointer { pkBuf in
                sk.withUnsafeMutableBufferPointer { skBuf in
                    crypto_sign_seed_keypair(
                        pkBuf.baseAddress!,
                        skBuf.baseAddress!,
                        seedBuf.baseAddress!
                    )
                }
            }
        }
        precondition(rc == 0, "crypto_sign_seed_keypair failed")
        return (pk, sk)
    }

    /// Sign with the keypair derived from a 32-byte seed. libsodium's
    /// crypto_sign_detached expects the 64-byte secret key returned by
    /// crypto_sign_seed_keypair (seed || pk), NOT the raw seed.
    static func signDetached(_ seed: [UInt8], _ message: [UInt8]) -> [UInt8] {
        _ = sodiumInited
        let (_, sk) = seedKeyPair(seed)
        var signature = [UInt8](repeating: 0, count: 64)
        var signatureLen: UInt64 = 0
        let rc = message.withUnsafeBufferPointer { msgBuf in
            sk.withUnsafeBufferPointer { skBuf in
                signature.withUnsafeMutableBufferPointer { sigBuf in
                    crypto_sign_detached(
                        sigBuf.baseAddress!,
                        &signatureLen,
                        msgBuf.baseAddress!,
                        UInt64(message.count),
                        skBuf.baseAddress!
                    )
                }
            }
        }
        precondition(rc == 0, "crypto_sign_detached failed")
        return signature
    }

    // ------------------------------------------------------------------
    // D2 note builders.
    // ------------------------------------------------------------------

    static func canonicalText(_ origin: String) -> [UInt8] {
        Array("\(origin)\n3\n\(rootB64)\n".utf8)
    }

    /// Real Ed25519 cosignature payload (76 B: key_id[4] || ts[8] || sig[64]).
    static func cosigPayload(wid: String, priv: [UInt8], canonical: [UInt8], corrupt: Bool) -> [UInt8] {
        let pk = seedKeyPair(priv).pk
        let keyId = D2NoteCrypto.deriveKeyId(name: wid, typ: D2NoteCrypto.payloadTypeEd25519, publicKey: pk)
        let message = D2NoteCrypto.buildCosignatureMessage(timestamp: fixTs, canonicalText: canonical)
        var sig = signDetached(priv, message)
        if corrupt { sig[0] ^= 0xFF }
        var payload = [UInt8]()
        payload.append(contentsOf: keyId)
        for i in 0..<8 {
            payload.append(UInt8((fixTs >> (56 - 8 * i)) & 0xFF))
        }
        payload.append(contentsOf: sig)
        precondition(payload.count == 76)
        return payload
    }

    enum NoteMode {
        case zero
        case real
        case tampered
    }

    /// D2 note with two cosignature lines for witnesses w1/w2.
    static func buildNote(_ origin: String, _ mode: NoteMode) -> String {
        let canonical = canonicalText(origin)
        var b64s: [String] = []
        for (wid, priv) in [("w1", privW1), ("w2", privW2)] {
            let payload: [UInt8]
            switch mode {
            case .zero:
                payload = [UInt8](repeating: 0, count: 76)
            case .real:
                payload = cosigPayload(wid: wid, priv: priv, canonical: canonical, corrupt: false)
            case .tampered:
                payload = cosigPayload(wid: wid, priv: priv, canonical: canonical, corrupt: true)
            }
            b64s.append(Data(payload).base64EncodedString())
        }
        return "\(origin)\n3\n\(rootB64)\n\n— w1 \(b64s[0])\n— w2 \(b64s[1])\n"
    }

    // ------------------------------------------------------------------
    // Evidence pack builders.
    // ------------------------------------------------------------------

    /// Bare manifest fixture (single-line JSON, exactly the bytes the seal
    /// signs).
    static let manifestJson =
        "{\"schemaVersion\":\"1.0\",\"system\":{\"systemId\":\"test-system\",\"version\":\"1.0\"," +
        "\"name\":\"Test System\",\"role\":\"provider\",\"riskTier\":\"minimal\"," +
        "\"retentionClass\":\"six_months\"},\"retention\":{\"systemId\":\"test-system\"," +
        "\"retentionClass\":\"six_months\",\"minRetainUntilUnix\":2000000000}," +
        "\"retentionSealReceiptId\":\"seal-1\",\"complianceArticles\":[\"art.9\"]," +
        "\"envelopes\":[],\"testReports\":[],\"exportedAtUnix\":1700000000}"

    /// Real Ed25519 retention seal over the canonical manifest bytes.
    static func sealJson(for manifest: [UInt8], priv: [UInt8]) -> String {
        let pk = seedKeyPair(priv).pk
        let kidHex = D2NoteCrypto.bytesToHex(Array(D2NoteCrypto.sha256(pk).prefix(8)))
        let manifestHashHex = D2NoteCrypto.bytesToHex(D2NoteCrypto.sha256(manifest))
        var message = D2NoteBundle.receiptV12Domain
        message.append(contentsOf: manifest)
        let sig = signDetached(priv, message)
        return "{\"receiptId\":\"seal-1\",\"alg\":\"Ed25519\",\"kid\":\"\(kidHex)\"," +
            "\"payloadSha256\":\"\(manifestHashHex)\",\"publicKeyHex\":\"\(D2NoteCrypto.bytesToHex(pk))\"," +
            "\"signatureHex\":\"\(D2NoteCrypto.bytesToHex(sig))\"}"
    }

    // ------------------------------------------------------------------
    // Filesystem helpers.
    // ------------------------------------------------------------------

    static func makeTempDir(_ name: String) -> String {
        let dir = NSTemporaryDirectory() + "d2mcp-tests-\(UUID().uuidString)-\(name)"
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        return dir
    }

    static func writeText(_ path: String, _ text: String) {
        try? text.write(toFile: path, atomically: true, encoding: .utf8)
    }

    static func writeBytes(_ path: String, _ bytes: [UInt8]) {
        try? Data(bytes).write(to: URL(fileURLWithPath: path))
    }

    /// Bundle directory: checkpoint.json + root.bin + checkpoint.note.
    @discardableResult
    static func makeBundle(_ dir: String, note: String) -> String {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        writeText(
            (dir as NSString).appendingPathComponent("checkpoint.json"),
            "{\"root\":\"\(rootHex)\",\"tree_size\":3,\"leaf_index\":0}"
        )
        writeBytes((dir as NSString).appendingPathComponent("root.bin"), rootBin)
        writeText((dir as NSString).appendingPathComponent("checkpoint.note"), note)
        return dir
    }

    /// Evidence pack directory: manifest.json (+ optional retentionSeal.json).
    @discardableResult
    static func makePack(_ dir: String, sealJson: String?) -> String {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        writeText((dir as NSString).appendingPathComponent("manifest.json"), manifestJson)
        if let sealJson {
            writeText((dir as NSString).appendingPathComponent("retentionSeal.json"), sealJson)
        }
        return dir
    }

    /// Directory with `.hex` witness public key files.
    @discardableResult
    static func writeKeysDir(_ dir: String, _ keys: [String: String]) -> String {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        for (name, hex) in keys {
            writeText((dir as NSString).appendingPathComponent("\(name).hex"), hex)
        }
        return dir
    }
}
