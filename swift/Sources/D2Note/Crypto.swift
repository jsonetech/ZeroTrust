import COQS
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import COpenSSL
import CSodium
#endif

public enum D2NoteError: Error, LocalizedError {
    case message(String)
    public var errorDescription: String? {
        if case .message(let m) = self { return m }
        return nil
    }
}

public enum D2NoteCrypto {
    public static let emDash: Character = "\u{2014}"
    public static let ed25519PubKeySize = 32
    public static let ed25519SigSize = 64
    public static let ed25519CosigPayloadSize = 4 + 8 + ed25519SigSize // 76
    public static let logPayloadSize = 68
    public static let mldsa44PubKeySize = 1312
    public static let mldsa44SigSize = 2420
    public static let mldsa44PayloadSize = 4 + 8 + mldsa44SigSize // 2432
    public static let cosignatureDomain = "cosignature/v1"

    public static let payloadTypeLog: UInt8 = 0x01
    public static let payloadTypeEd25519: UInt8 = 0x04
    public static let payloadTypeMlDsa44: UInt8 = 0x06

    public static func keyIdEqual(_ got: [UInt8], _ expected: [UInt8]) -> Bool {
        guard got.count == 4 && expected.count == 4 else { return false }
        var diff: UInt8 = 0
        for i in 0..<4 { diff |= got[i] ^ expected[i] }
        return diff == 0
    }

    public static func isZeroKey(_ pub: [UInt8]) -> Bool {
        var acc: UInt8 = 0
        for b in pub { acc |= b }
        return acc == 0
    }

    public static func buildCosignatureMessage(timestamp: UInt64, canonicalText: [UInt8]) -> [UInt8] {
        var out = Array("\(cosignatureDomain)\ntime \(timestamp)\n".utf8)
        out.append(contentsOf: canonicalText)
        return out
    }

    public static func readUInt64BE(_ bytes: [UInt8], offset: Int) -> UInt64 {
        var val: UInt64 = 0
        for i in 0..<8 {
            val = (val << 8) | UInt64(bytes[offset + i])
        }
        return val
    }

    public static func deriveKeyId(name: String, typ: UInt8, publicKey: [UInt8]) -> [UInt8] {
        var data = Data()
        data.append(contentsOf: name.utf8)
        data.append(0x0A)
        data.append(typ)
        data.append(contentsOf: publicKey)
        #if canImport(CryptoKit)
        let digest = SHA256.hash(data: data)
        return Array(digest.prefix(4))
        #else
        let bytes = [UInt8](data)
        var digest = [UInt8](repeating: 0, count: 32)
        var outLen: UInt32 = 0
        _ = bytes.withUnsafeBytes { ptr in
            EVP_Digest(ptr.baseAddress, bytes.count, &digest, &outLen, EVP_sha256(), nil)
        }
        return Array(digest.prefix(4))
        #endif
    }

    public static func decodeBase64Strict(_ b64: String) throws -> [UInt8] {
        guard !b64.isEmpty, b64.count % 4 == 0 else {
            throw D2NoteError.message("invalid base64: empty or bad length")
        }
        for scalar in b64.unicodeScalars {
            let isValid =
                (scalar.value >= 65 && scalar.value <= 90) || // A-Z
                (scalar.value >= 97 && scalar.value <= 122) || // a-z
                (scalar.value >= 48 && scalar.value <= 57) || // 0-9
                scalar.value == 43 || scalar.value == 47 || scalar.value == 61 // + / =
            if !isValid {
                throw D2NoteError.message("invalid base64: bad character")
            }
        }
        guard let data = Data(base64Encoded: b64), data.base64EncodedString() == b64 else {
            throw D2NoteError.message("invalid base64: non-canonical padding")
        }
        return [UInt8](data)
    }

    public static func decodeHex(_ hex: String) throws -> [UInt8] {
        guard hex.count % 2 == 0 else {
            throw D2NoteError.message("invalid hex length")
        }
        var out: [UInt8] = []
        out.reserveCapacity(hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            let pair = hex[idx..<next]
            guard let b = UInt8(pair, radix: 16) else {
                throw D2NoteError.message("invalid hex character")
            }
            out.append(b)
            idx = next
        }
        return out
    }

    public static func bytesToHex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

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

    public static func decodePublicKey32(_ val: String) throws -> [UInt8] {
        if let b = try? decodeHex(val), b.count == ed25519PubKeySize { return b }
        if let b = try? decodeBase64Strict(val), b.count == ed25519PubKeySize { return b }
        throw D2NoteError.message("public key must be 32 bytes in hex or base64 C2SP")
    }

    public static func decodeWitnessPublicKey(_ val: String) throws -> [UInt8] {
        if let b = try? decodeHex(val), b.count == ed25519PubKeySize || b.count == mldsa44PubKeySize {
            return b
        }
        if let b = try? decodeBase64Strict(val), b.count == ed25519PubKeySize || b.count == mldsa44PubKeySize {
            return b
        }
        throw D2NoteError.message("witness public key must be Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes) in hex or base64")
    }

    public static func classifyPayload(_ payload: [UInt8]) throws -> UInt8 {
        switch payload.count {
        case logPayloadSize: return payloadTypeLog
        case ed25519CosigPayloadSize: return payloadTypeEd25519
        case mldsa44PayloadSize: return payloadTypeMlDsa44
        default: throw D2NoteError.message("payload length not supported: \(payload.count)")
        }
    }

    public static func validateWitnessId(_ wid: String) throws {
        guard !wid.isEmpty else {
            throw D2NoteError.message("witness_id empty")
        }
        for c in wid {
            if c == " " || c == "\t" || c == "\r" || c == "\n" {
                throw D2NoteError.message("witness_id contains whitespace")
            }
        }
    }

    public static func verifyEd25519(witnessId: String, signature: [UInt8], message: [UInt8], publicKey: [UInt8]) throws -> Bool {
        guard publicKey.count == ed25519PubKeySize else {
            throw D2NoteError.message("key for \(witnessId) is not 32 bytes")
        }
        guard signature.count == ed25519SigSize else { return false }
        #if canImport(CryptoKit)
        do {
            let pk = try Curve25519.Signing.PublicKey(rawRepresentation: Data(publicKey))
            return pk.isValidSignature(Data(signature), for: Data(message))
        } catch {
            return false
        }
        #else
        _ = sodium_init()
        let rc = signature.withUnsafeBytes { sigPtr in
            message.withUnsafeBytes { msgPtr in
                publicKey.withUnsafeBytes { pkPtr in
                    crypto_sign_verify_detached(
                        sigPtr.bindMemory(to: UInt8.self).baseAddress!,
                        msgPtr.bindMemory(to: UInt8.self).baseAddress,
                        UInt64(message.count),
                        pkPtr.bindMemory(to: UInt8.self).baseAddress!
                    )
                }
            }
        }
        return rc == 0
        #endif
    }

    public static func verifyMlDsa44(witnessId: String, signature: [UInt8], message: [UInt8], publicKey: [UInt8]) throws -> Bool {
        guard signature.count == mldsa44SigSize else {
            throw D2NoteError.message("ML-DSA-44 signature for \(witnessId) is not \(mldsa44SigSize) bytes")
        }
        guard publicKey.count == mldsa44PubKeySize else { return false }
        guard let sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_44) else {
            return false
        }
        defer { OQS_SIG_free(sig) }
        let status = message.withUnsafeBytes { msgPtr in
            signature.withUnsafeBytes { sigPtr in
                publicKey.withUnsafeBytes { pkPtr in
                    OQS_SIG_verify(
                        sig,
                        msgPtr.bindMemory(to: UInt8.self).baseAddress,
                        message.count,
                        sigPtr.bindMemory(to: UInt8.self).baseAddress,
                        signature.count,
                        pkPtr.bindMemory(to: UInt8.self).baseAddress
                    )
                }
            }
        }
        return status == OQS_SUCCESS
    }
}
