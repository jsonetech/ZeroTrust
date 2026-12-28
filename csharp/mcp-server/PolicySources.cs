using D2Note.Verify;

namespace D2Note.McpServer;

/// <summary>Merged trust anchors plus the derived trusted receipt keys.</summary>
public sealed record PolicySources(Policy Policy, byte[][] TrustedReceiptKeys, bool KeysProvided);

public static class PolicySourcesBuilder
{
    /// <summary>
    /// Merge server-side trust anchors (startup flags only) with optional per-call
    /// sources: a policy file, a witness-keys dir (verify_d2) and/or a trust-keys dir
    /// (verify_evidence_pack). Invalid or unreadable per-call sources are ignored so
    /// the server anchors still apply: ignoring sources can never produce OK/0
    /// (fail-closed is preserved).
    /// </summary>
    public static PolicySources Build(string? policyFile = null, string? witnessKeysDir = null, string? trustKeysDir = null)
    {
        var policy = new Policy();
        if (ServerConfig.TrustedPolicy is { } trusted)
        {
            policy.LogVkeys.AddRange(trusted.LogVkeys);
            policy.Witnesses.AddRange(trusted.Witnesses);
            policy.ReceiptKeys.AddRange(trusted.ReceiptKeys);
        }

        var seenReceiptKeys = new HashSet<string>(policy.ReceiptKeys.Select(Crypto.BytesToHex));
        foreach (var key in ServerConfig.TrustedKeys)
        {
            if (seenReceiptKeys.Add(Crypto.BytesToHex(key)))
                policy.ReceiptKeys.Add(key);
        }

        if (policyFile is not null)
        {
            try
            {
                var loaded = PolicyLoader.Load(policyFile);
                policy.LogVkeys.AddRange(loaded.LogVkeys);
                policy.Witnesses.AddRange(loaded.Witnesses);
                foreach (var rk in loaded.ReceiptKeys)
                {
                    if (seenReceiptKeys.Add(Crypto.BytesToHex(rk)))
                        policy.ReceiptKeys.Add(rk);
                }
            }
            catch
            {
                // Fail-closed: an invalid per-call policy file is ignored; the
                // server-side anchors still apply and cannot be weakened.
            }
        }

        foreach (var dir in new[] { witnessKeysDir, trustKeysDir })
        {
            if (dir is null)
                continue;
            try
            {
                // Note: PolicyLoader.MergeWitnessKeys would drop ReceiptKeys when
                // rebuilding the merged policy, silently discarding server anchors.
                // Merge witness dirs manually so every anchor is preserved.
                var keys = PolicyLoader.ReadWitnessKeysDir(dir);
                var knownWitnesses = new HashSet<string>(policy.Witnesses.Select(w => w.Name));
                foreach (var (witnessId, publicKey) in keys)
                {
                    if (knownWitnesses.Add(witnessId))
                        policy.Witnesses.Add(new WitnessPolicy
                        {
                            Name = witnessId,
                            Operator = witnessId,
                            PublicKey = publicKey,
                        });
                }
            }
            catch
            {
                // Fail-closed: unreadable per-call key dirs are ignored.
            }
        }

        var trustedReceiptKeys = policy.TrustedReceiptKeys();
        var keysProvided = trustedReceiptKeys.Length > 0
                           || policy.LogVkeys.Count > 0
                           || policy.Witnesses.Count > 0;
        return new PolicySources(policy, trustedReceiptKeys, keysProvided);
    }
}
