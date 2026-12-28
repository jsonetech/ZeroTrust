using System.Text;
using D2Note.McpServer;
using D2Note.Verify;

namespace D2Note.McpServer;

public static class Program
{
    private const string UsageText =
        """
        usage: dotnet run --project csharp/mcp-server [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]

        MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.

        Flags:
          --trusted-key HEX      Trusted Ed25519 public key (64 hex chars, 32 bytes,
                                 non-zero). Repeatable.
          --trusted-policy PATH  Trusted JSON policy file (receipt_keys, logs,
                                 witnesses).
          --parse-only           Parse flags and exit 0 (self-test).
          -h, --help             Show this help and exit.

        Security (fail-closed):
          Without trusted keys or --trusted-policy, verify_d2 and verify_evidence_pack
          return UNVERIFIED/FAIL (exit 17/18), never OK/0. Trusted keys are configured
          only via server startup flags, never injected from the model.
        """;

    public static int Main(string[] args)
    {
        ParsedFlags flags;
        try
        {
            flags = ServerFlags.ParseServerArgs(args);
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"FAIL: {ex.Message}");
            return Quorum.ExitUsage;
        }

        if (flags.HelpRequested)
        {
            Console.WriteLine(UsageText);
            return 0;
        }

        Policy? trustedPolicy = null;
        if (flags.TrustedPolicyPath is not null)
        {
            try
            {
                trustedPolicy = PolicyLoader.Load(flags.TrustedPolicyPath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    $"FAIL: cannot load --trusted-policy '{flags.TrustedPolicyPath}': {ex.Message}");
                return Quorum.ExitUsage;
            }
        }

        ServerConfig.Apply(flags.TrustedKeys, trustedPolicy);

        if (flags.ParseOnly)
        {
            Console.WriteLine(
                $"parse-only OK: trusted_keys={flags.TrustedKeys.Count}, " +
                $"trusted_policy={flags.TrustedPolicyPath ?? "none"}");
            return 0;
        }

        // UTF-8 stdio: the protocol itself is JSON (ASCII-safe output encoding),
        // but tool arguments may carry arbitrary UTF-8 paths and note bodies.
        // The stdout writer must NOT emit a UTF-8 BOM: MCP clients expect the
        // first line to start with '{'.
        using var stdin = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
        using var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false))
        {
            AutoFlush = true,
        };
        JsonRpc.Serve(stdin, stdout);
        return 0;
    }
}
