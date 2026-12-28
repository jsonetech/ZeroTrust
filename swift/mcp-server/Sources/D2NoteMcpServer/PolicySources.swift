// SPDX-License-Identifier: Apache-2.0
import D2Note
import Foundation

/// Merged trust anchors plus the derived trusted receipt keys.
///
/// Merge order (mirrors the Java PolicySources / C mcp_build_call_policy):
/// 1. server `--trusted-policy` (logs, witnesses, receipt keys)
/// 2. server `--trusted-key` anchors, as receipt keys ONLY — they
///    authenticate retention seals but never satisfy the witness quorum
/// 3. optional per-call policy file (invalid files are ignored so server
///    anchors still apply — fail-closed is preserved)
/// 4. optional per-call witness-keys / trust-keys dirs (unreadable dirs are
///    ignored)
///
/// IMPORTANT: `Policy.mergeWitnessKeys` in the D2Note library rebuilds the
/// merged policy WITHOUT receipt keys, silently discarding server anchors.
/// The witness-dir merge here is therefore done MANUALLY so every anchor is
/// preserved (the same trap was solved manually in the Java and C MCP
/// servers).
public struct PolicySources {
    public let policy: Policy
    public let trustedReceiptKeys: [[UInt8]]
    public let keysProvided: Bool

    public static func build(
        config: ServerConfig,
        policyFile: String?,
        witnessKeysDir: String?,
        trustKeysDir: String?
    ) -> PolicySources {
        let policy = Policy()
        if let serverPolicy = config.trustedPolicy {
            policy.logVkeys = serverPolicy.logVkeys
            policy.witnesses = serverPolicy.witnesses
            policy.receiptKeys = serverPolicy.receiptKeys
        }

        var seenReceiptKeys = Set(policy.receiptKeys.map(D2NoteCrypto.bytesToHex))
        for key in config.trustedKeys {
            let hex = D2NoteCrypto.bytesToHex(key)
            if seenReceiptKeys.insert(hex).inserted {
                policy.receiptKeys.append(key)
            }
        }

        if let policyFile, !policyFile.isEmpty {
            do {
                let loaded = try Policy.load(path: policyFile)
                // Preserve first-wins semantics for logs/witnesses from the
                // server policy while still absorbing per-call anchors.
                policy.logVkeys.append(contentsOf: loaded.logVkeys)
                policy.witnesses.append(contentsOf: loaded.witnesses)
                for rk in loaded.receiptKeys {
                    let hex = D2NoteCrypto.bytesToHex(rk)
                    if seenReceiptKeys.insert(hex).inserted {
                        policy.receiptKeys.append(rk)
                    }
                }
            } catch {
                // Fail-closed: an invalid per-call policy file is ignored;
                // the server-side anchors still apply and cannot be weakened.
                FileHandle.standardError.write(Data("MCP: ignoring invalid per-call policy file: \(error.localizedDescription)\n".utf8))
            }
        }

        for dir in [witnessKeysDir, trustKeysDir] {
            guard let dir, !dir.isEmpty else { continue }
            do {
                // Manual merge: Policy.mergeWitnessKeys would drop
                // receiptKeys when rebuilding the merged policy, silently
                // discarding server anchors.
                let keys = try Policy.readWitnessKeysDir(dir)
                var knownWitnesses = Set(policy.witnesses.map(\.name))
                for (wid, publicKey) in keys {
                    if knownWitnesses.insert(wid).inserted {
                        policy.witnesses.append(
                            WitnessPolicy(name: wid, operatorId: wid, publicKey: publicKey)
                        )
                    }
                }
            } catch {
                // Fail-closed: unreadable per-call key dirs are ignored.
                FileHandle.standardError.write(Data("MCP: ignoring unreadable per-call keys dir: \(error.localizedDescription)\n".utf8))
            }
        }

        let trustedReceiptKeys = policy.trustedReceiptKeys()
        let keysProvided = !trustedReceiptKeys.isEmpty
            || !policy.logVkeys.isEmpty
            || !policy.witnesses.isEmpty
        return PolicySources(
            policy: policy,
            trustedReceiptKeys: trustedReceiptKeys,
            keysProvided: keysProvided
        )
    }
}
