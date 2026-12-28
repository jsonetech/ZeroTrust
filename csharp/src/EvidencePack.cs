// SPDX-License-Identifier: Apache-2.0
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace D2Note.Verify;

public sealed class EvidencePackVerdict
{
    [JsonPropertyName("ok")] public bool Ok { get; set; }
    [JsonPropertyName("status")] public string? Status { get; set; }
    [JsonPropertyName("exit_code")] public int ExitCode { get; set; }
    [JsonPropertyName("systemId")] public string SystemId { get; set; } = "";
    [JsonPropertyName("systemVersion")] public string SystemVersion { get; set; } = "";
    [JsonPropertyName("retentionClass")] public string RetentionClass { get; set; } = "";
    [JsonPropertyName("complianceCount")] public int ComplianceCount { get; set; }
    [JsonPropertyName("envelopeCount")] public int EnvelopeCount { get; set; }
    [JsonPropertyName("testReportCount")] public int TestReportCount { get; set; }
    [JsonPropertyName("outOfEnvelopeCount")] public int OutOfEnvelopeCount { get; set; }
    [JsonPropertyName("retentionSealReceiptId")] public string RetentionSealReceiptId { get; set; } = "";
    [JsonPropertyName("warnings")] public List<string> Warnings { get; set; } = new();
    [JsonPropertyName("errors")] public List<string> Errors { get; set; } = new();
}

public static class EvidencePack
{
    private static readonly byte[] ReceiptV12Domain = Encoding.UTF8.GetBytes("nexus-acp/receipt/v1.2\0");
    private static readonly HashSet<string> ValidRiskTiers = new(StringComparer.Ordinal)
    {
        "prohibited", "high_risk_annex_i", "high_risk_annex_iii", "limited_art50", "minimal",
    };
    private static readonly HashSet<string> ValidRoles = new(StringComparer.Ordinal)
    {
        "provider", "deployer", "component_vendor", "rebrander_art25",
    };
    private static readonly HashSet<string> ValidRetentionClasses = new(StringComparer.Ordinal)
    {
        "six_months", "six_years", "ten_years",
    };

    // ------------------------------------------------------------------
    // Canonical manifest-byte extraction (exact bytes the seal signs).
    // ------------------------------------------------------------------

    static byte[]? RawJsonObjectValue(byte[] raw, string key)
    {
        var needle = Encoding.UTF8.GetBytes("\"" + key + "\"");
        var idx = IndexOf(raw, needle);
        if (idx < 0) return null;
        var i = idx + needle.Length;
        while (i < raw.Length && IsWs(raw[i])) i++;
        if (i >= raw.Length || raw[i] != (byte)':') return null;
        i++;
        while (i < raw.Length && IsWs(raw[i])) i++;
        if (i >= raw.Length || raw[i] != (byte)'{') return null;
        var start = i;
        var depth = 0;
        var inString = false;
        var escaped = false;
        for (; i < raw.Length; i++)
        {
            var c = (char)raw[i];
            if (inString)
            {
                if (escaped) { escaped = false; }
                else if (c == '\\') { escaped = true; }
                else if (c == '"') { inString = false; }
                continue;
            }
            if (c == '"') { inString = true; }
            else if (c == '{') { depth++; }
            else if (c == '}')
            {
                depth--;
                if (depth == 0) return raw[start..(i + 1)];
            }
        }
        return null;
    }

    static bool IsWs(byte b) => b is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';

    static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j]) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    // ------------------------------------------------------------------
    // Parse: raw manifest or {manifest, retentionSeal} envelope.
    // ------------------------------------------------------------------

    public static (JsonElement Manifest, JsonElement? Seal, byte[] ManifestCanon) ParseEvidencePackDocument(byte[] raw)
    {
        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new FormatException("evidence pack JSON must be an object");

        byte[] manifestCanon = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("manifest", out var wrapped) && wrapped.ValueKind == JsonValueKind.Object
            ? RawJsonObjectValue(raw, "manifest") ?? Encoding.UTF8.GetBytes(wrapped.GetRawText())
            : raw;

        JsonElement? seal = null;
        if (root.TryGetProperty("retentionSeal", out var s) && s.ValueKind == JsonValueKind.Object)
            seal = s.Clone();

        // Re-parse manifest bytes to get a JsonElement rooted at the manifest object.
        using var manifestDoc = JsonDocument.Parse(manifestCanon);
        var manifest = manifestDoc.RootElement.Clone();
        return (manifest, seal, manifestCanon);
    }

    public static JsonElement ParseEvidencePack(byte[] raw)
    {
        var (manifest, _, _) = ParseEvidencePackDocument(raw);
        return manifest;
    }

    // ------------------------------------------------------------------
    // Shape validation (fail-closed).
    // ------------------------------------------------------------------

    static string GetString(JsonElement obj, string prop)
        => obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString() ?? ""
            : "";

    static ulong GetUInt64(JsonElement obj, string prop)
        => obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetUInt64(out var val)
            ? val
            : 0;

    public static EvidencePackVerdict VerifyEvidencePackShape(JsonElement manifest)
    {
        var verdict = new EvidencePackVerdict();
        var system = manifest.TryGetProperty("system", out var s) && s.ValueKind == JsonValueKind.Object ? s : default;
        var retention = manifest.TryGetProperty("retention", out var r) && r.ValueKind == JsonValueKind.Object ? r : default;
        var envelopes = manifest.TryGetProperty("envelopes", out var e) && e.ValueKind == JsonValueKind.Array ? e : default;
        var reports = manifest.TryGetProperty("testReports", out var tr) && tr.ValueKind == JsonValueKind.Array ? tr : default;
        var articles = manifest.TryGetProperty("complianceArticles", out var ca) && ca.ValueKind == JsonValueKind.Array ? ca : default;

        var schemaVersion = GetString(manifest, "schemaVersion");
        var sysId = GetString(system, "systemId");
        var sysVersion = GetString(system, "version");
        var sysName = GetString(system, "name");
        var role = GetString(system, "role");
        var riskTier = GetString(system, "riskTier");
        var sysRetention = GetString(system, "retentionClass");
        var retSysId = GetString(retention, "systemId");
        var retClass = GetString(retention, "retentionClass");
        var minRetain = GetUInt64(retention, "minRetainUntilUnix");
        var exportedAt = GetUInt64(manifest, "exportedAtUnix");
        var sealId = GetString(manifest, "retentionSealReceiptId");

        verdict.SystemId = sysId;
        verdict.SystemVersion = sysVersion;
        verdict.RetentionClass = retClass;
        verdict.RetentionSealReceiptId = sealId;
        verdict.ComplianceCount = articles.ValueKind == JsonValueKind.Array ? articles.GetArrayLength() : 0;
        verdict.EnvelopeCount = envelopes.ValueKind == JsonValueKind.Array ? envelopes.GetArrayLength() : 0;
        verdict.TestReportCount = reports.ValueKind == JsonValueKind.Array ? reports.GetArrayLength() : 0;

        if (schemaVersion != "1.0") verdict.Errors.Add($"unsupported schemaVersion \"{schemaVersion}\" (expected \"1.0\")");
        if (string.IsNullOrWhiteSpace(sysId)) verdict.Errors.Add("missing system.systemId");
        if (string.IsNullOrWhiteSpace(sysVersion)) verdict.Errors.Add("missing system.version");
        if (string.IsNullOrWhiteSpace(sysName)) verdict.Errors.Add("missing system.name");
        if (!ValidRoles.Contains(role)) verdict.Errors.Add($"invalid system.role \"{role}\"");
        if (!ValidRiskTiers.Contains(riskTier)) verdict.Errors.Add($"invalid system.riskTier \"{riskTier}\"");
        if (!ValidRetentionClasses.Contains(sysRetention)) verdict.Errors.Add($"invalid system.retentionClass \"{sysRetention}\"");

        if (system.ValueKind == JsonValueKind.Object &&
            system.TryGetProperty("assessment6_3", out var assess) &&
            assess.ValueKind == JsonValueKind.Object)
        {
            var profiling = assess.TryGetProperty("performsProfiling", out var pf) && pf.ValueKind == JsonValueKind.True;
            var exemption = GetString(assess, "exemption");
            if (profiling && !string.IsNullOrEmpty(exemption) && exemption != "none")
                verdict.Errors.Add("profiling excludes Art. 6(3) exemption");
        }

        var blockedDeploy = system.ValueKind == JsonValueKind.Object &&
                            system.TryGetProperty("blockedDeploy", out var bd) &&
                            bd.ValueKind == JsonValueKind.True;
        if (riskTier == "prohibited" && !blockedDeploy)
            verdict.Errors.Add("prohibited system must set blockedDeploy=true");

        if (retSysId != sysId) verdict.Errors.Add("retention.systemId does not match system.systemId");
        if (!ValidRetentionClasses.Contains(retClass)) verdict.Errors.Add($"invalid retention.retentionClass \"{retClass}\"");
        if (minRetain < exportedAt) verdict.Errors.Add("retention.minRetainUntilUnix precedes exportedAtUnix");
        if (string.IsNullOrWhiteSpace(sealId)) verdict.Errors.Add("missing retentionSealReceiptId");

        if (articles.ValueKind != JsonValueKind.Array || articles.GetArrayLength() == 0)
        {
            verdict.Errors.Add("missing complianceArticles");
        }
        else
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var art in articles.EnumerateArray())
            {
                var value = art.ValueKind == JsonValueKind.String ? art.GetString() ?? "" : "";
                if (string.IsNullOrWhiteSpace(value)) verdict.Errors.Add("empty entry in complianceArticles");
                else if (!seen.Add(value)) verdict.Errors.Add($"duplicate entry \"{value}\" in complianceArticles");
            }
        }

        var envIds = new HashSet<string>(StringComparer.Ordinal);
        if (envelopes.ValueKind == JsonValueKind.Array)
        {
            foreach (var env in envelopes.EnumerateArray())
            {
                if (env.ValueKind != JsonValueKind.Object) { verdict.Errors.Add("invalid change envelope entry"); continue; }
                var payload = env.TryGetProperty("payload", out var p) && p.ValueKind == JsonValueKind.Object ? p : default;
                var eid = GetString(payload, "envelopeId");
                var rid = GetString(env, "receiptId");
                if (string.IsNullOrEmpty(eid) || string.IsNullOrEmpty(rid))
                {
                    verdict.Errors.Add("change envelope missing receiptId or envelopeId");
                    continue;
                }
                if (GetString(payload, "systemId") != sysId)
                    verdict.Errors.Add($"envelope \"{eid}\" belongs to different systemId");
                envIds.Add(eid);
            }
        }

        if (reports.ValueKind == JsonValueKind.Array)
        {
            foreach (var rep in reports.EnumerateArray())
            {
                if (rep.ValueKind != JsonValueKind.Object) { verdict.Errors.Add("invalid test report entry"); continue; }
                var payload = rep.TryGetProperty("payload", out var p) && p.ValueKind == JsonValueKind.Object ? p : default;
                var sid = GetString(payload, "suiteId");
                var rid = GetString(rep, "receiptId");
                if (string.IsNullOrEmpty(sid) || string.IsNullOrEmpty(rid))
                {
                    verdict.Errors.Add("test report missing receiptId or suiteId");
                    continue;
                }
                if (GetString(payload, "systemId") != sysId)
                    verdict.Errors.Add($"test report \"{sid}\" belongs to different systemId");
                var envRef = GetString(payload, "envelopeId");
                if (!string.IsNullOrEmpty(envRef) && !envIds.Contains(envRef))
                    verdict.Warnings.Add($"test report \"{sid}\" references unknown envelopeId \"{envRef}\"");
                if (payload.ValueKind == JsonValueKind.Object &&
                    payload.TryGetProperty("withinEnvelope", out var we) &&
                    we.ValueKind == JsonValueKind.False)
                {
                    verdict.OutOfEnvelopeCount++;
                    verdict.Warnings.Add($"test report \"{sid}\" breached change envelope");
                }
            }
        }

        verdict.Ok = verdict.Errors.Count == 0;
        return verdict;
    }

    // ------------------------------------------------------------------
    // Retention seal cryptographic verification.
    // ------------------------------------------------------------------

    public static (int ExitCode, string? Error) VerifyRetentionSeal(JsonElement manifest, JsonElement? seal, byte[] manifestCanon, byte[][] trustedKeys)
    {
        if (trustedKeys == null || trustedKeys.Length == 0)
            return (18, "evidence pack requires trust keys (--policy receipt_keys/logs or --trust-keys)");
        if (seal is null)
            return (10, "missing signed retentionSeal: evidence pack cannot be authenticated");
        var s = seal.Value;
        if (GetString(s, "alg") != "Ed25519")
            return (10, "retentionSeal alg must be Ed25519");
        var receiptId = GetString(s, "receiptId");
        if (string.IsNullOrEmpty(receiptId) || receiptId != GetString(manifest, "retentionSealReceiptId"))
            return (10, "retentionSeal receiptId does not match manifest retentionSealReceiptId");

        var pubHex = GetString(s, "publicKeyHex");
        var kid = GetString(s, "kid");
        var payloadSha = GetString(s, "payloadSha256");
        var sigHex = GetString(s, "signatureHex");
        if (pubHex.Length != 64 || !IsLowercaseHex(pubHex) ||
            kid.Length != 16 || !IsLowercaseHex(kid) ||
            payloadSha.Length != 64 || !IsLowercaseHex(payloadSha) ||
            sigHex.Length != 128 || !IsLowercaseHex(sigHex))
            return (10, "retentionSeal has invalid hex fields");

        byte[] pubKey;
        try { pubKey = Convert.FromHexString(pubHex); }
        catch { return (10, "retentionSeal publicKeyHex is invalid or all-zero"); }
        if (pubKey.Length != 32 || Crypto.IsZeroKey(pubKey))
            return (10, "retentionSeal publicKeyHex is invalid or all-zero");
        if (!trustedKeys.Any(pk => pk.AsSpan().SequenceEqual(pubKey)))
            return (18, "retentionSeal publicKeyHex is not trusted by policy or trust-keys");
        var expectedKid = Convert.ToHexStringLower(SHA256.HashData(pubKey)[..8]);
        if (expectedKid != kid)
            return (10, "retentionSeal kid differs from SHA-256(publicKey)[:8]");
        var manifestHash = Convert.ToHexStringLower(SHA256.HashData(manifestCanon));
        if (manifestHash != payloadSha)
            return (10, "retentionSeal payloadSha256 differs from manifest hash");
        byte[] sig;
        try { sig = Convert.FromHexString(sigHex); }
        catch { return (10, "retentionSeal signatureHex decode failed"); }
        if (sig.Length != 64)
            return (10, "retentionSeal signatureHex decode failed");
        var msg = new byte[ReceiptV12Domain.Length + manifestCanon.Length];
        Buffer.BlockCopy(ReceiptV12Domain, 0, msg, 0, ReceiptV12Domain.Length);
        Buffer.BlockCopy(manifestCanon, 0, msg, ReceiptV12Domain.Length, manifestCanon.Length);
        if (!Crypto.VerifyEd25519("retentionSeal", sig, msg, pubKey))
            return (10, "retentionSeal Ed25519 signature invalid");
        return (0, null);
    }

    static bool IsLowercaseHex(string s) =>
        s.Length > 0 && s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    // ------------------------------------------------------------------
    // Strict verification: shape + seal crypto.
    // ------------------------------------------------------------------

    public static EvidencePackVerdict VerifyEvidencePackStrict(JsonElement manifest, JsonElement? seal, byte[] manifestCanon, byte[][] trustedKeys, bool allowUnverified)
    {
        var v = VerifyEvidencePackShape(manifest);
        var (code, err) = VerifyRetentionSeal(manifest, seal, manifestCanon, trustedKeys);
        if (err is not null)
        {
            if (allowUnverified && (code == 18 || err.Contains("missing signed retentionSeal")))
            {
                v.Status = "UNVERIFIED";
                v.ExitCode = 18;
                v.Errors.Add($"UNVERIFIED: {err} (--allow-unverified)");
            }
            else
            {
                v.Status = "FAIL";
                v.ExitCode = code;
                v.Errors.Add(err);
            }
        }
        if (v.Status is null)
        {
            if (v.Errors.Count > 0)
            {
                v.Status = "FAIL";
                v.ExitCode = 4;
            }
            else
            {
                v.Status = "OK";
                v.ExitCode = 0;
            }
        }
        v.Ok = v.Status == "OK" && v.Errors.Count == 0;
        return v;
    }

    // Backward-compatible shape-only verification (no seal crypto).
    public static EvidencePackVerdict VerifyEvidencePack(JsonElement manifest)
    {
        return VerifyEvidencePackShape(manifest);
    }

    // ------------------------------------------------------------------
    // CLI.
    // ------------------------------------------------------------------

    public static int RunCli(string[] args)
    {
        var jsonOut = args.Contains("--json");
        var filtered = args.Where(a => a != "--json").ToArray();

        string? policyFile = null;
        string? trustKeysDir = null;
        bool allowUnverified = false;
        string? path = null;

        for (var i = 0; i < filtered.Length; i++)
        {
            var arg = filtered[i];
            if (arg == "--policy")
            {
                if (i + 1 >= filtered.Length) { Console.Error.WriteLine("FAIL: --policy requires a file path"); return 2; }
                policyFile = filtered[++i];
            }
            else if (arg == "--trust-keys")
            {
                if (i + 1 >= filtered.Length) { Console.Error.WriteLine("FAIL: --trust-keys requires a directory path"); return 2; }
                trustKeysDir = filtered[++i];
            }
            else if (arg == "--allow-unverified")
            {
                allowUnverified = true;
            }
            else if (arg.StartsWith("-"))
            {
                Console.Error.WriteLine($"FAIL: unknown flag: {arg}");
                return 2;
            }
            else if (path is null)
            {
                path = arg;
            }
            else
            {
                Console.Error.WriteLine($"FAIL: unexpected argument: {arg}");
                return 2;
            }
        }

        if (path is null)
        {
            Console.Error.WriteLine("usage: verify-d2 --evidence-pack <pack-dir|manifest.json> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]");
            return 2;
        }

        Policy? policy = null;
        if (policyFile is not null)
        {
            try { policy = PolicyLoader.Load(policyFile); }
            catch (IOException ex) { Console.Error.WriteLine($"FAIL: policy not readable: {ex.Message}"); return 3; }
            catch (Exception ex) { Console.Error.WriteLine($"FAIL: policy invalid: {ex.Message}"); return 4; }
        }
        if (trustKeysDir is not null)
        {
            try
            {
                var keys = PolicyLoader.ReadWitnessKeysDir(trustKeysDir);
                policy = PolicyLoader.MergeWitnessKeys(policy, keys);
            }
            catch (IOException ex) { Console.Error.WriteLine($"FAIL: trust-keys/ not readable: {ex.Message}"); return 3; }
        }

        var trustedKeys = policy?.TrustedReceiptKeys() ?? Array.Empty<byte[]>();

        byte[] raw;
        bool isDir = Directory.Exists(path);
        if (isDir)
        {
            raw = null!;
            foreach (var name in new[] { "manifest.json", "evidence-pack.json" })
            {
                var cand = Path.Combine(path, name);
                if (File.Exists(cand))
                {
                    try { raw = File.ReadAllBytes(cand); } catch { raw = null!; }
                    break;
                }
            }
            if (raw is null) { Console.Error.WriteLine("FAIL: manifest.json not found in evidence pack directory"); return 3; }
        }
        else
        {
            try { raw = File.ReadAllBytes(path); }
            catch (Exception ex) { Console.Error.WriteLine($"FAIL: read manifest: {ex.Message}"); return 3; }
        }

        JsonElement manifest = default;
        JsonElement? seal = null;
        byte[] manifestCanon = Array.Empty<byte>();
        try { (manifest, seal, manifestCanon) = ParseEvidencePackDocument(raw); }
        catch (Exception ex) { Console.Error.WriteLine($"FAIL: {ex.Message}"); return 4; }

        // A separate retentionSeal.json in a pack directory takes priority over a wrapper seal.
        if (isDir)
        {
            var sealCand = Path.Combine(path, "retentionSeal.json");
            if (File.Exists(sealCand))
            {
                try
                {
                    var fileSealRaw = File.ReadAllBytes(sealCand);
                    using var fsd = JsonDocument.Parse(fileSealRaw);
                    var fileSeal = fsd.RootElement.Clone();
                    if (fileSeal.ValueKind == JsonValueKind.Object)
                        seal = fileSeal;
                }
                catch (JsonException ex) { Console.Error.WriteLine($"FAIL: invalid retentionSeal.json: {ex.Message}"); return 4; }
            }
        }

        var verdict = VerifyEvidencePackStrict(manifest, seal, manifestCanon, trustedKeys, allowUnverified);
        var jsonOpts = new JsonSerializerOptions { WriteIndented = true };
        if (jsonOut)
        {
            Console.WriteLine(JsonSerializer.Serialize(verdict, jsonOpts));
        }
        else if (verdict.Ok)
        {
            Console.WriteLine($"OK: {verdict.SystemId}@{verdict.SystemVersion} ({verdict.ComplianceCount} articles, {verdict.EnvelopeCount} envelopes, {verdict.TestReportCount} reports, {verdict.OutOfEnvelopeCount} drift warnings)");
        }
        else
        {
            Console.Error.WriteLine($"FAIL: {string.Join("; ", verdict.Errors)}");
        }
        return verdict.ExitCode;
    }
}
