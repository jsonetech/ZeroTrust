using System.Text.Json.Serialization;

namespace D2Note.Verify;

public sealed class VerdictOutput
{
    [JsonPropertyName("ok")]
    public bool Ok { get; init; }

    [JsonPropertyName("status")]
    public required string Status { get; init; }

    [JsonPropertyName("exit_code")]
    public int ExitCode { get; init; }

    [JsonPropertyName("origin")]
    public string? Origin { get; init; }

    [JsonPropertyName("tree_size")]
    public ulong? TreeSize { get; init; }

    [JsonPropertyName("root")]
    public string? Root { get; init; }

    [JsonPropertyName("cosignatures")]
    public int Cosignatures { get; init; }

    [JsonPropertyName("verified")]
    public int Verified { get; init; }

    [JsonPropertyName("legacy")]
    public bool Legacy { get; init; }

    [JsonPropertyName("log_verified")]
    public bool LogVerified { get; init; }

    [JsonPropertyName("merkle_verified")]
    public bool MerkleVerified { get; set; }

    [JsonPropertyName("receipt_verified")]
    public bool ReceiptVerified { get; set; }

    [JsonPropertyName("tsa_status")]
    public string? TsaStatus { get; set; }

    [JsonPropertyName("message")]
    public required string Message { get; init; }
}

public static class Quorum
{
    public const int ExitOk = 0;
    public const int ExitUsage = 2;
    public const int ExitRead = 3;
    public const int ExitFormat = 4;
    public const int ExitCrypto = 10;
    public const int ExitQuorum = 17;
    public const int ExitPolicy = 18;

    public static void VerifyRootAgainstJson(CheckpointNote note, byte[] rootBin, ulong treeSizeJson)
    {
        if (!note.Root.AsSpan().SequenceEqual(rootBin))
            throw new InvalidOperationException("checkpoint.note root differs from root.bin");
        if (note.TreeSize != treeSizeJson)
            throw new InvalidOperationException($"checkpoint.note tree_size {note.TreeSize} differs from checkpoint.json {treeSizeJson}");
    }

    public static void ValidateLeafIndex(ulong leafIndex, ulong treeSize)
    {
        if (leafIndex >= treeSize)
            throw new FormatException($"checkpoint.json leaf_index {leafIndex} must be less than tree_size {treeSize}");
    }

    public static VerdictOutput Verify(CheckpointNote note, Policy? policy, bool logSignatureVerified, bool keysProvided, bool allowUnverified = false)
    {
        var cosigs = note.DistinctCosignatures();
        var verified = note.VerifiedCosignatures();
        var rootHex = Crypto.BytesToHex(note.Root);

        if (policy is not null && policy.LogVkeyForOrigin(note.Origin) is not null && !logSignatureVerified)
        {
            return new VerdictOutput
            {
                Ok = false,
                Status = "FAIL",
                ExitCode = ExitPolicy,
                Origin = note.Origin,
                TreeSize = note.TreeSize,
                Root = rootHex,
                Cosignatures = cosigs,
                Verified = verified,
                LogVerified = logSignatureVerified,
                Message = "log checkpoint signature required but not verified"
            };
        }

        if (cosigs >= 2 && verified == 0 && keysProvided)
        {
            return new VerdictOutput
            {
                Ok = false,
                Status = "FAIL",
                ExitCode = ExitQuorum,
                Origin = note.Origin,
                TreeSize = note.TreeSize,
                Root = rootHex,
                Cosignatures = cosigs,
                Verified = verified,
                LogVerified = logSignatureVerified,
                Message = "at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)"
            };
        }

        if (cosigs >= 2 && verified >= 2)
        {
            return new VerdictOutput
            {
                Ok = true,
                Status = "OK",
                ExitCode = ExitOk,
                Origin = note.Origin,
                TreeSize = note.TreeSize,
                Root = rootHex,
                Cosignatures = cosigs,
                Verified = verified,
                LogVerified = logSignatureVerified,
                Message = $"OK: checkpoint.note binds tree_size {note.TreeSize} and root {rootHex} ({verified} cosignatures verified offline)"
            };
        }

        if (cosigs >= 2 && verified == 0)
        {
            if (allowUnverified)
            {
                return new VerdictOutput
                {
                    Ok = false,
                    Status = "UNVERIFIED",
                    ExitCode = ExitQuorum,
                    Origin = note.Origin,
                    TreeSize = note.TreeSize,
                    Root = rootHex,
                    Cosignatures = cosigs,
                    Verified = verified,
                    LogVerified = logSignatureVerified,
                    Message = $"UNVERIFIED: witness-keys absent: {cosigs} cosignatures present, none verified (--allow-unverified)"
                };
            }
            return new VerdictOutput
            {
                Ok = false,
                Status = "FAIL",
                ExitCode = ExitQuorum,
                Origin = note.Origin,
                TreeSize = note.TreeSize,
                Root = rootHex,
                Cosignatures = cosigs,
                Verified = verified,
                LogVerified = logSignatureVerified,
                Message = "trust keys required: at least 2 witness cosignatures must verify with witness-keys or --policy keys (witness-keys absent)"
            };
        }

        if (cosigs >= 2 && verified >= 1)
        {
            return new VerdictOutput
            {
                Ok = false,
                Status = "FAIL",
                ExitCode = ExitQuorum,
                Origin = note.Origin,
                TreeSize = note.TreeSize,
                Root = rootHex,
                Cosignatures = cosigs,
                Verified = verified,
                LogVerified = logSignatureVerified,
                Message = $"at least 2 witness cosignatures must verify with witness-keys, verified {verified}"
            };
        }

        if (cosigs < 2)
        {
            if (!keysProvided && allowUnverified)
            {
                return new VerdictOutput
                {
                    Ok = false,
                    Status = "UNVERIFIED",
                    ExitCode = ExitQuorum,
                    Origin = note.Origin,
                    TreeSize = note.TreeSize,
                    Root = rootHex,
                    Cosignatures = cosigs,
                    Verified = verified,
                    LogVerified = logSignatureVerified,
                    Message = $"UNVERIFIED: witness-keys absent: {cosigs} cosignatures present, none verified (--allow-unverified)"
                };
            }
            if (!keysProvided)
            {
                return new VerdictOutput
                {
                    Ok = false,
                    Status = "FAIL",
                    ExitCode = ExitQuorum,
                    Origin = note.Origin,
                    TreeSize = note.TreeSize,
                    Root = rootHex,
                    Cosignatures = cosigs,
                    Verified = verified,
                    LogVerified = logSignatureVerified,
                    Message = "trust keys required: provide witness-keys or --policy keys to verify checkpoint.note"
                };
            }
            return new VerdictOutput
            {
                Ok = false,
                Status = "FAIL",
                ExitCode = ExitQuorum,
                Origin = note.Origin,
                TreeSize = note.TreeSize,
                Root = rootHex,
                Cosignatures = cosigs,
                Verified = verified,
                LogVerified = logSignatureVerified,
                Message = $"checkpoint.note needs at least 2 witness cosignatures, found {cosigs}"
            };
        }

        return new VerdictOutput
        {
            Ok = false,
            Status = "FAIL",
            ExitCode = ExitQuorum,
            Origin = note.Origin,
            TreeSize = note.TreeSize,
            Root = rootHex,
            Cosignatures = cosigs,
            Verified = verified,
            LogVerified = logSignatureVerified,
            Message = "checkpoint.note verification failed"
        };
    }

    public static int ClassifyError(string msg)
    {
        if (msg.Contains("log checkpoint signature required") || msg.Contains("log signature required but no log key"))
            return ExitPolicy;
        if (msg.Contains("log signature invalid") || msg.Contains("key_id mismatch") || msg.Contains("root differs"))
            return ExitCrypto;
        if (msg.Contains("at least 2 witness cosignatures") || msg.Contains("needs at least 2 witness cosignatures"))
            return ExitQuorum;
        if (msg.Contains("invalid D2 signature line") || msg.Contains("blank line") ||
            msg.Contains("not base64") || msg.Contains("does not match origin") ||
            msg.Contains("requires a blank line") || msg.Contains("truncated"))
            return ExitFormat;
        return ExitQuorum;
    }
}
