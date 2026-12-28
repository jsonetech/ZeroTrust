// SPDX-License-Identifier: Apache-2.0
import D2Note
import Foundation

/// Server-side trust configuration, populated ONLY from startup flags.
///
/// Security model (fail-closed):
/// - `--trusted-key HEX` keys are receipt-key anchors: they authenticate
///   retention seals but NEVER satisfy the witness cosignature quorum of
///   verify_d2.
/// - `--trusted-policy PATH` loads a JSON policy (receipt_keys, logs,
///   witnesses).
/// - The model can never inject keys through tool arguments; per-call
///   policy/key-dir sources merge ON TOP of these anchors and can never
///   weaken them.
public final class ServerConfig {
    /// Ed25519 public keys registered via `--trusted-key` (32 bytes each).
    public private(set) var trustedKeys: [[UInt8]] = []

    /// Policy loaded via `--trusted-policy`.
    public private(set) var trustedPolicy: Policy?

    public init() {}

    /// Validate and register a 64-hex Ed25519 public key. Returns false for
    /// wrong length, non-hex input, or an all-zero key. Duplicates are
    /// accepted (deduplicated) without failing.
    @discardableResult
    public func addTrustedKeyHex(_ hex: String) -> Bool {
        let clean = hex.filter { !$0.isWhitespace }
        guard clean.count == 64 else { return false }
        let upper = clean.uppercased()
        let allowed = Set("0123456789ABCDEF")
        guard upper.allSatisfy({ allowed.contains($0) }) else { return false }
        guard let key = try? D2NoteCrypto.decodeHex(clean.lowercased()),
              key.count == D2NoteCrypto.ed25519PubKeySize,
              !D2NoteCrypto.isZeroKey(key) else {
            return false
        }
        let keyHex = D2NoteCrypto.bytesToHex(key)
        if trustedKeys.contains(where: { D2NoteCrypto.bytesToHex($0) == keyHex }) {
            return true
        }
        trustedKeys.append(key)
        return true
    }

    /// Load `--trusted-policy PATH`. Returns an error message on failure.
    @discardableResult
    public func loadTrustedPolicy(path: String) -> String? {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)) else {
            return "cannot load --trusted-policy '\(path)': not readable"
        }
        do {
            trustedPolicy = try Policy.parseJSON(data)
            return nil
        } catch {
            return "cannot load --trusted-policy '\(path)': \(error.localizedDescription)"
        }
    }

    /// Result of parsing the command line.
    public struct Startup {
        public var ok: Bool
        public var parseOnly: Bool
        public var help: Bool
    }

    /// Parse startup flags into this configuration. Invalid flags print a
    /// "FAIL:" message to stderr and make `ok` false (the caller exits 2).
    public static func parseArguments(_ args: [String], into config: ServerConfig) -> Startup {
        var parseOnly = false
        var help = false
        var index = 0
        while index < args.count {
            let arg = args[index]
            if arg == "--parse-only" {
                parseOnly = true
            } else if arg == "-h" || arg == "--help" {
                help = true
            } else if arg == "--trusted-key" {
                guard index + 1 < args.count else {
                    FileHandle.standardError.write(Data("FAIL: --trusted-key requires a 64-hex Ed25519 public key\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
                index += 1
                if !config.addTrustedKeyHex(args[index]) {
                    FileHandle.standardError.write(Data("FAIL: invalid --trusted-key '\(args[index])' (must be 64 hex chars, 32 bytes, non-zero)\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
            } else if arg.hasPrefix("--trusted-key=") {
                let value = String(arg.dropFirst("--trusted-key=".count))
                if !config.addTrustedKeyHex(value) {
                    FileHandle.standardError.write(Data("FAIL: invalid --trusted-key '\(value)' (must be 64 hex chars, 32 bytes, non-zero)\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
            } else if arg == "--trusted-policy" {
                guard index + 1 < args.count else {
                    FileHandle.standardError.write(Data("FAIL: --trusted-policy requires a file path\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
                index += 1
                if let error = config.loadTrustedPolicy(path: args[index]) {
                    FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
            } else if arg.hasPrefix("--trusted-policy=") {
                let value = String(arg.dropFirst("--trusted-policy=".count))
                guard !value.isEmpty else {
                    FileHandle.standardError.write(Data("FAIL: --trusted-policy requires a file path\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
                if let error = config.loadTrustedPolicy(path: value) {
                    FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
                    return Startup(ok: false, parseOnly: false, help: false)
                }
            } else {
                FileHandle.standardError.write(Data("FAIL: unknown flag: \(arg)\n".utf8))
                return Startup(ok: false, parseOnly: false, help: false)
            }
            index += 1
        }
        return Startup(ok: true, parseOnly: parseOnly, help: help)
    }
}
