using D2Note.Verify;

namespace D2Note.McpServer;

/// <summary>
/// Server-side trust anchors, configured only through startup flags
/// (--trusted-key, --trusted-policy). Tool arguments can never inject keys.
/// Reset in tests to guarantee each test starts from a keyless server.
/// </summary>
public static class ServerConfig
{
    /// <summary>Ed25519 trusted public keys passed via --trusted-key (hex).</summary>
    public static List<byte[]> TrustedKeys { get; } = [];

    /// <summary>Trusted policy loaded from --trusted-policy (receipt_keys, logs, witnesses).</summary>
    public static Policy? TrustedPolicy { get; private set; }

    public static void Apply(IEnumerable<byte[]> trustedKeys, Policy? trustedPolicy)
    {
        TrustedKeys.Clear();
        TrustedKeys.AddRange(trustedKeys);
        TrustedPolicy = trustedPolicy;
    }

    /// <summary>Reset server-side trust anchors (used by tests).</summary>
    public static void Reset()
    {
        TrustedKeys.Clear();
        TrustedPolicy = null;
    }
}
