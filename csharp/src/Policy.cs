using System.Text.Json;
using System.Text.Json.Serialization;

namespace D2Note.Verify;

public sealed class LogVkey
{
    public required string Origin { get; init; }
    public required byte[] KeyId { get; init; }
    public required byte[] PublicKey { get; init; }
}

public sealed class WitnessPolicy
{
    public required string Name { get; init; }
    public required string Operator { get; init; }
    public required byte[] PublicKey { get; init; }
}

public sealed class Policy
{
    public List<LogVkey> LogVkeys { get; } = [];
    public List<WitnessPolicy> Witnesses { get; } = [];

    public LogVkey? LogVkeyForOrigin(string origin) =>
        LogVkeys.FirstOrDefault(l => l.Origin == origin);

    public string OperatorForWitness(string wid) =>
        Witnesses.FirstOrDefault(w => w.Name == wid)?.Operator ?? "";

    public byte[]? WitnessPublicKey(string wid) =>
        Witnesses.FirstOrDefault(w => w.Name == wid)?.PublicKey;
}

internal sealed class PolicyJson
{
    [JsonPropertyName("policy_version")]
    public uint PolicyVersion { get; set; }

    [JsonPropertyName("logs")]
    public List<LogEntryJson>? Logs { get; set; }

    [JsonPropertyName("witnesses")]
    public List<WitnessEntryJson>? Witnesses { get; set; }
}

internal sealed class LogEntryJson
{
    [JsonPropertyName("origin")]
    public string Origin { get; set; } = "";

    [JsonPropertyName("key_id")]
    public string KeyId { get; set; } = "";

    [JsonPropertyName("public_key")]
    public string PublicKey { get; set; } = "";
}

internal sealed class WitnessEntryJson
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("operator")]
    public string Operator { get; set; } = "";

    [JsonPropertyName("vkey")]
    public string VKey { get; set; } = "";
}

public static class PolicyLoader
{
    public static Policy ParseJson(string raw)
    {
        var pj = JsonSerializer.Deserialize<PolicyJson>(raw)
                 ?? throw new FormatException("policy JSON is empty");
        var p = new Policy();

        foreach (var lg in pj.Logs ?? [])
        {
            var pk = Crypto.DecodePublicKey32(lg.PublicKey);
            var keyId = Crypto.DecodeHex(lg.KeyId);
            if (keyId.Length != 4)
                throw new FormatException($"log key_id for {lg.Origin} must be 4 hex bytes");
            p.LogVkeys.Add(new LogVkey { Origin = lg.Origin, KeyId = keyId, PublicKey = pk });
        }

        foreach (var w in pj.Witnesses ?? [])
        {
            var pk = Crypto.DecodeWitnessPublicKey(w.VKey);
            p.Witnesses.Add(new WitnessPolicy { Name = w.Name, Operator = w.Operator, PublicKey = pk });
        }

        return p;
    }

    public static Policy Load(string path) => ParseJson(File.ReadAllText(path));

    public static Dictionary<string, byte[]> ReadWitnessKeysDir(string dir)
    {
        var keys = new Dictionary<string, byte[]>();
        foreach (var file in Directory.EnumerateFiles(dir, "*.hex"))
        {
            var wid = Path.GetFileNameWithoutExtension(file);
            try
            {
                var content = File.ReadAllText(file)
                    .Replace("\r\n", "")
                    .Replace("\r", "")
                    .Replace("\n", "")
                    .Trim();
                keys[wid] = Crypto.DecodeWitnessPublicKey(content);
            }
            catch { }
        }
        return keys;
    }

    public static Policy? MergeWitnessKeys(Policy? policy, Dictionary<string, byte[]> keys)
    {
        if (keys.Count == 0) return policy;
        var merged = new Policy();
        if (policy is not null)
        {
            merged.LogVkeys.AddRange(policy.LogVkeys);
            merged.Witnesses.AddRange(policy.Witnesses);
        }
        var existing = new HashSet<string>(merged.Witnesses.Select(w => w.Name));
        foreach (var (wid, pk) in keys)
        {
            if (existing.Contains(wid)) continue;
            merged.Witnesses.Add(new WitnessPolicy { Name = wid, Operator = wid, PublicKey = pk });
        }
        return merged;
    }
}
