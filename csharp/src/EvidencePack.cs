// SPDX-License-Identifier: Apache-2.0
using System.Text.Json;
using System.Text.Json.Serialization;

namespace D2Note.Verify;

public sealed class EvidencePackVerdict
{
    [JsonPropertyName("ok")] public bool Ok { get; set; }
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

    public static JsonElement ParseEvidencePack(byte[] raw)
    {
        using var doc = JsonDocument.Parse(raw);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new FormatException("evidence pack JSON must be an object");
        if (root.TryGetProperty("manifest", out var wrapped) && wrapped.ValueKind == JsonValueKind.Object)
            root = wrapped;
        if (!root.TryGetProperty("schemaVersion", out var sv) || sv.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(sv.GetString()))
            throw new FormatException("missing schemaVersion");
        return root.Clone();
    }

    private static string GetString(JsonElement obj, string prop)
        => obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.String
            ? el.GetString() ?? ""
            : "";

    private static ulong GetUInt64(JsonElement obj, string prop)
        => obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(prop, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetUInt64(out var val)
            ? val
            : 0;

    public static EvidencePackVerdict VerifyEvidencePack(JsonElement manifest)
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

    public static int RunCli(string[] args)
    {
        var jsonOut = args.Contains("--json");
        var paths = args.Where(a => a != "--json").ToArray();
        if (paths.Length != 1)
        {
            Console.Error.WriteLine("usage: verify-d2 --evidence-pack <manifest.json> [--json]");
            return 2;
        }
        byte[] raw;
        try { raw = File.ReadAllBytes(paths[0]); }
        catch (Exception ex) { Console.Error.WriteLine($"FAIL: read manifest: {ex.Message}"); return 3; }
        JsonElement manifest;
        try { manifest = ParseEvidencePack(raw); }
        catch (Exception ex) { Console.Error.WriteLine($"FAIL: {ex.Message}"); return 4; }
        var verdict = VerifyEvidencePack(manifest);
        if (jsonOut)
            Console.WriteLine(JsonSerializer.Serialize(verdict, new JsonSerializerOptions { WriteIndented = true }));
        else if (verdict.Ok)
            Console.WriteLine($"OK: {verdict.SystemId}@{verdict.SystemVersion} ({verdict.ComplianceCount} articles, {verdict.EnvelopeCount} envelopes, {verdict.TestReportCount} reports, {verdict.OutOfEnvelopeCount} drift warnings)");
        else
            Console.Error.WriteLine($"FAIL: {string.Join("; ", verdict.Errors)}");
        return verdict.Ok ? 0 : 4;
    }
}
