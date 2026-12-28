using System.Text.RegularExpressions;
using D2Note.Verify;

namespace D2Note.McpServer;

/// <summary>Startup flags parsed from the command line.</summary>
public sealed class ParsedFlags
{
    public List<byte[]> TrustedKeys { get; } = [];
    public string? TrustedPolicyPath { get; set; }
    public bool ParseOnly { get; set; }
    public bool HelpRequested { get; set; }
}

public static class ServerFlags
{
    private static readonly Regex Hex64 = new("^[0-9a-fA-F]{64}$", RegexOptions.Compiled);

    /// <summary>
    /// Parse server startup flags. Supports both "--flag VALUE" and "--flag=VALUE"
    /// forms. Throws <see cref="ArgumentException"/> on invalid input.
    /// </summary>
    public static ParsedFlags ParseServerArgs(string[] argv)
    {
        var flags = new ParsedFlags();
        for (var i = 0; i < argv.Length; i++)
        {
            var arg = argv[i];
            if (arg == "--trusted-key" || arg.StartsWith("--trusted-key=", StringComparison.Ordinal))
            {
                var raw = FlagValue(argv, ref i, arg, "--trusted-key", "a 64-hex Ed25519 public key").Trim();
                if (!Hex64.IsMatch(raw))
                    throw new ArgumentException(
                        $"invalid --trusted-key '{raw}' (must be 64 hex chars, 32 bytes, non-zero)");
                var key = Crypto.DecodeHex(raw);
                if (Crypto.IsZeroKey(key))
                    throw new ArgumentException($"invalid --trusted-key '{raw}' (must be non-zero)");
                flags.TrustedKeys.Add(key);
            }
            else if (arg == "--trusted-policy" || arg.StartsWith("--trusted-policy=", StringComparison.Ordinal))
            {
                var path = FlagValue(argv, ref i, arg, "--trusted-policy", "a file path");
                if (path.Length == 0)
                    throw new ArgumentException("--trusted-policy requires a file path");
                flags.TrustedPolicyPath = path;
            }
            else if (arg == "--parse-only")
            {
                flags.ParseOnly = true;
            }
            else if (arg is "-h" or "--help")
            {
                flags.HelpRequested = true;
            }
            else
            {
                throw new ArgumentException($"unknown flag: {arg}");
            }
        }
        return flags;
    }

    /// <summary>Resolve "--flag VALUE" and "--flag=VALUE"; advances the index past the value.</summary>
    private static string FlagValue(string[] argv, ref int i, string arg, string prefix, string what)
    {
        if (arg.StartsWith(prefix + "=", StringComparison.Ordinal))
            return arg[(prefix.Length + 1)..];
        if (i + 1 >= argv.Length)
            throw new ArgumentException($"{prefix} requires {what}");
        return argv[++i];
    }
}
