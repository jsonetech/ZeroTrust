using System.Text.Json;
using System.Text.Json.Nodes;
using D2Note.Verify;

namespace D2Note.McpServer;

/// <summary>A tool was called with invalid or missing arguments.</summary>
public sealed class ToolParamException(string message) : Exception(message);

/// <summary>tools/call referenced an unregistered tool.</summary>
public sealed class UnknownToolException(string message) : Exception(message);

public static class Tools
{
    // ------------------------------------------------------------------
    // verify_d2
    // ------------------------------------------------------------------

    /// <summary>
    /// Offline D2/C2SP verification over a checkpoint bundle. Fail-closed:
    /// without trusted keys the result is FAIL/UNVERIFIED with a non-zero
    /// exit code, never ok=true / exit_code 0.
    /// </summary>
    public static JsonObject RunVerifyD2(JsonObject args)
    {
        var bundleDir = GetStringParam(args, "bundle_dir");
        var witnessKeysDir = GetOptStringParam(args, "witness_keys_dir", "verify_d2");
        var policyFile = GetOptStringParam(args, "policy_file", "verify_d2");
        var allowUnverified = GetBoolFlag(args, "allow_unverified");

        if (string.IsNullOrEmpty(bundleDir))
            throw new ToolParamException("verify_d2 requires bundle_dir (string)");

        // checkpoint.json
        string cpRaw;
        try
        {
            cpRaw = File.ReadAllText(Path.Combine(bundleDir, "checkpoint.json"));
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitRead, $"checkpoint.json not readable: {ex.Message}");
        }

        ulong treeSize;
        ulong leafIndex;
        try
        {
            using var doc = JsonDocument.Parse(cpRaw);
            var cp = doc.RootElement;
            if (cp.ValueKind != JsonValueKind.Object)
                return Fail(Quorum.ExitFormat, "checkpoint.json must be a JSON object");

            var rootHex = cp.TryGetProperty("root", out var rootEl) && rootEl.ValueKind == JsonValueKind.String
                ? rootEl.GetString() ?? ""
                : "";
            if (rootHex.Length != 64 || !rootHex.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f')))
                return Fail(Quorum.ExitFormat, "checkpoint.json root must be 64 lowercase hex characters");

            if (!TryGetUInt64(cp, "tree_size", out treeSize) || !TryGetUInt64(cp, "leaf_index", out leafIndex))
                return Fail(Quorum.ExitFormat, "checkpoint.json tree_size and leaf_index must be integers");
        }
        catch (JsonException ex)
        {
            return Fail(Quorum.ExitFormat, $"checkpoint.json invalid JSON: {ex.Message}");
        }

        // root.bin + checkpoint.note
        byte[] rootBin;
        try
        {
            rootBin = File.ReadAllBytes(Path.Combine(bundleDir, "root.bin"));
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitRead, $"root.bin not readable: {ex.Message}");
        }
        if (rootBin.Length != 32)
            return Fail(Quorum.ExitFormat, "root.bin must be exactly 32 bytes");

        string noteText;
        try
        {
            noteText = File.ReadAllText(Path.Combine(bundleDir, "checkpoint.note"));
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitRead, $"checkpoint.note not readable: {ex.Message}");
        }

        CheckpointNote note;
        try
        {
            note = Parser.ParseNoteD2(noteText);
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitFormat, ex.Message);
        }

        if (note.IsLegacy)
            return Fail(Quorum.ExitQuorum,
                $"legacy origin {note.Origin} is not witnessed (D2 not applicable)");

        var sources = PolicySourcesBuilder.Build(policyFile, witnessKeysDir, null);

        try
        {
            Quorum.VerifyRootAgainstJson(note, rootBin, treeSize);
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitCrypto, ex.Message);
        }
        try
        {
            Quorum.ValidateLeafIndex(leafIndex, treeSize);
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ExitFormat, ex.Message);
        }

        var (bundleRes, bundleCode, bundleErr) =
            Bundle.VerifyBundleArtifacts(bundleDir, leafIndex, treeSize, note.Root, sources.TrustedReceiptKeys);
        if (bundleErr is not null)
            return Fail(bundleCode, bundleErr);

        var lines = Parser.SplitNoteLines(noteText);
        var sigLines = lines.Length > 3 ? lines[3..] : [];
        try
        {
            Parser.ProcessSignatures(note, sigLines, sources.Policy);
        }
        catch (Exception ex)
        {
            return Fail(Quorum.ClassifyError(ex.Message), ex.Message);
        }

        var verdict = Quorum.Verify(note, sources.Policy, note.LogSignatureVerified,
            sources.KeysProvided, allowUnverified);
        verdict.MerkleVerified = bundleRes.MerkleVerified;
        verdict.ReceiptVerified = bundleRes.ReceiptVerified;
        verdict.TsaStatus = bundleRes.TsaStatus;

        return new JsonObject
        {
            ["ok"] = verdict.Ok,
            ["status"] = verdict.Status,
            ["exit_code"] = verdict.ExitCode,
            ["message"] = verdict.Message,
            ["details"] = JsonSerializer.SerializeToNode(verdict),
        };
    }

    // ------------------------------------------------------------------
    // verify_evidence_pack
    // ------------------------------------------------------------------

    /// <summary>
    /// Verify an Auditor Evidence Pack with its Ed25519 retention seal.
    /// Fail-closed: without trusted keys the pack cannot be authenticated and
    /// the result is FAIL/UNVERIFIED with a non-zero exit code, never OK/0.
    /// </summary>
    public static JsonObject RunVerifyEvidencePack(JsonObject args)
    {
        var packDir = GetStringParam(args, "pack_dir");
        var policyFile = GetOptStringParam(args, "policy_file", "verify_evidence_pack");
        var trustKeysDir = GetOptStringParam(args, "trust_keys_dir", "verify_evidence_pack");
        var allowUnverified = GetBoolFlag(args, "allow_unverified");

        if (string.IsNullOrEmpty(packDir))
            throw new ToolParamException("verify_evidence_pack requires pack_dir (string)");

        string manifestPath;
        if (Directory.Exists(packDir))
        {
            manifestPath = "";
            foreach (var name in new[] { "manifest.json", "evidence-pack.json" })
            {
                var candidate = Path.Combine(packDir, name);
                if (File.Exists(candidate))
                {
                    manifestPath = candidate;
                    break;
                }
            }
            if (manifestPath.Length == 0)
                return EvFail(Quorum.ExitRead, "manifest.json not found in evidence pack directory");
        }
        else if (File.Exists(packDir))
        {
            manifestPath = packDir;
        }
        else
        {
            return EvFail(Quorum.ExitRead, $"evidence pack not readable: {packDir}");
        }

        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(manifestPath);
        }
        catch (Exception ex)
        {
            return EvFail(Quorum.ExitRead, $"read manifest: {ex.Message}");
        }

        JsonElement manifest;
        JsonElement? seal;
        byte[] manifestCanon;
        try
        {
            (manifest, seal, manifestCanon) = EvidencePack.ParseEvidencePackDocument(raw);
        }
        catch (Exception ex)
        {
            return EvFail(Quorum.ExitFormat, ex.Message);
        }

        // A separate retentionSeal.json in the pack directory takes priority.
        if (Directory.Exists(packDir))
        {
            var sealPath = Path.Combine(packDir, "retentionSeal.json");
            if (File.Exists(sealPath))
            {
                string sealRaw;
                try
                {
                    sealRaw = File.ReadAllText(sealPath);
                }
                catch (Exception ex)
                {
                    return EvFail(Quorum.ExitRead, $"read retentionSeal.json: {ex.Message}");
                }
                try
                {
                    using var sealDoc = JsonDocument.Parse(sealRaw);
                    if (sealDoc.RootElement.ValueKind == JsonValueKind.Object)
                        seal = sealDoc.RootElement.Clone();
                }
                catch (JsonException ex)
                {
                    return EvFail(Quorum.ExitFormat, $"invalid retentionSeal.json: {ex.Message}");
                }
            }
        }

        var sources = PolicySourcesBuilder.Build(policyFile, null, trustKeysDir);

        var verdict = EvidencePack.VerifyEvidencePackStrict(
            manifest, seal, manifestCanon, sources.TrustedReceiptKeys, allowUnverified);

        return new JsonObject
        {
            ["ok"] = verdict.Ok,
            ["status"] = verdict.Status,
            ["exit_code"] = verdict.ExitCode,
            ["message"] = EvMessage(verdict),
            ["details"] = JsonSerializer.SerializeToNode(verdict),
        };
    }

    private static string EvMessage(EvidencePackVerdict verdict)
    {
        if (verdict.Ok)
            return $"OK: evidence pack verified ({verdict.SystemId}@{verdict.SystemVersion})";
        var errors = verdict.Errors.Count > 0
            ? verdict.Errors
            : new List<string> { "verification failed" };
        var joined = string.Join("; ", errors);
        return verdict.Status == "UNVERIFIED" ? joined : $"FAIL: {joined}";
    }

    // ------------------------------------------------------------------
    // explain_verdict
    // ------------------------------------------------------------------

    /// <summary>Translate an exit code or status into human-readable language.</summary>
    public static string ExplainVerdict(JsonObject args)
    {
        string? status = null;
        if (args.TryGetPropertyValue("status", out var statusNode) && statusNode is not null)
        {
            if (statusNode is JsonValue sv && sv.TryGetValue<string>(out var s))
                status = s;
            else
                throw new ToolParamException("explain_verdict: status must be a string");
        }

        int? exitCode = null;
        if (args.TryGetPropertyValue("exit_code", out var codeNode) && codeNode is not null)
        {
            if (codeNode is JsonValue cv && cv.TryGetValue<int>(out var code))
                exitCode = code;
            else
                throw new ToolParamException("explain_verdict: exit_code must be an integer");
        }

        if (status is null && exitCode is null)
            throw new ToolParamException("explain_verdict requires exit_code or status");

        if (!string.IsNullOrEmpty(status))
        {
            return status switch
            {
                "OK" => "OK: verification succeeded. The D2/C2SP checkpoint is signed and verified against trusted keys.",
                "UNVERIFIED" => "UNVERIFIED: no trusted keys available, or --allow-unverified was used without full verification. Never treated as OK/0 without trusted keys.",
                "FAIL" => $"FAIL: verification failed (exit code {exitCode?.ToString() ?? "unknown"}). See error details.",
                "WARNING" => "WARNING: legacy status, replaced by UNVERIFIED in the current version.",
                _ => $"Unknown status: {status}",
            };
        }

        if (exitCode is null)
            return "Unknown status: (empty)";
        return exitCode.Value switch
        {
            Quorum.ExitOk => "OK (0): verification succeeded; the checkpoint is valid and signed.",
            Quorum.ExitUsage => "Usage error (2): invalid command line arguments.",
            Quorum.ExitRead => "Read error (3): a bundle file or directory could not be read.",
            Quorum.ExitFormat => "Format error (4): checkpoint.note, checkpoint.json, root.bin, or non-canonical base64.",
            Quorum.ExitCrypto => "Cryptographic/integrity error (10): invalid log signature, root mismatch, or invalid retention seal.",
            Quorum.ExitQuorum => "Insufficient quorum / missing trust keys (17): fewer than 2 verified cosignatures, same operator, fail-open with provided keys, or no trusted keys (legacy). Never OK/0 without trusted keys.",
            Quorum.ExitPolicy => "Policy violation (18): LogVkey declared but log signature missing; retention seal not trusted by policy.",
            _ => $"Unknown exit code: {exitCode.Value}",
        };
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static JsonObject Fail(int exitCode, string message)
    {
        var details = new JsonObject
        {
            ["ok"] = false,
            ["status"] = "FAIL",
            ["exit_code"] = exitCode,
            ["cosignatures"] = 0,
            ["verified"] = 0,
            ["message"] = message,
        };
        return new JsonObject
        {
            ["ok"] = false,
            ["status"] = "FAIL",
            ["exit_code"] = exitCode,
            ["message"] = message,
            ["details"] = details,
        };
    }

    private static JsonObject EvFail(int exitCode, params string[] errors)
    {
        var message = string.Join("; ", errors);
        var errorArray = new JsonArray();
        foreach (var err in errors)
            errorArray.Add(err);

        var details = new JsonObject
        {
            ["ok"] = false,
            ["status"] = "FAIL",
            ["exit_code"] = exitCode,
            ["systemId"] = "",
            ["systemVersion"] = "",
            ["retentionClass"] = "",
            ["complianceCount"] = 0,
            ["envelopeCount"] = 0,
            ["testReportCount"] = 0,
            ["outOfEnvelopeCount"] = 0,
            ["retentionSealReceiptId"] = "",
            ["warnings"] = new JsonArray(),
            ["errors"] = errorArray,
        };
        return new JsonObject
        {
            ["ok"] = false,
            ["status"] = "FAIL",
            ["exit_code"] = exitCode,
            ["message"] = message,
            ["details"] = details,
        };
    }

    private static string? GetStringParam(JsonObject args, string name)
    {
        if (!args.TryGetPropertyValue(name, out var node) || node is null)
            return null;
        if (node is JsonValue v && v.TryGetValue<string>(out var s))
            return s;
        throw new ToolParamException($"{name} must be a string");
    }

    private static string? GetOptStringParam(JsonObject args, string name, string tool)
    {
        if (!args.TryGetPropertyValue(name, out var node) || node is null)
            return null;
        if (node is JsonValue v && v.TryGetValue<string>(out var s))
            return s;
        throw new ToolParamException($"{tool}: {name} must be a string");
    }

    /// <summary>Coerce a boolean flag; non-boolean values are falsy (never throws).</summary>
    private static bool GetBoolFlag(JsonObject args, string name) =>
        args.TryGetPropertyValue(name, out var node)
        && node is JsonValue v
        && v.TryGetValue<bool>(out var flag)
        && flag;

    private static bool TryGetUInt64(JsonElement obj, string prop, out ulong value)
    {
        value = 0;
        return obj.ValueKind == JsonValueKind.Object
               && obj.TryGetProperty(prop, out var el)
               && el.ValueKind == JsonValueKind.Number
               && el.TryGetUInt64(out value);
    }
}
