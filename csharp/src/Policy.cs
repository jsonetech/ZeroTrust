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
    public List<byte[]> ReceiptKeys { get; } = [];

    public LogVkey? LogVkeyForOrigin(string origin) =>
        LogVkeys.FirstOrDefault(l => l.Origin == origin);

    public string OperatorForWitness(string wid) =>
        Witnesses.FirstOrDefault(w => w.Name == wid)?.Operator ?? "";

    public byte[]? WitnessPublicKey(string wid) =>
        Witnesses.FirstOrDefault(w => w.Name == wid)?.PublicKey;

    public byte[][] TrustedReceiptKeys()
    {
        var outList = new List<byte[]>();
        var seen = new HashSet<string>();
        void Add(byte[] pk)
        {
            if (pk.Length != 32 || Crypto.IsZeroKey(pk)) return;
            var hex = Crypto.BytesToHex(pk);
            if (!seen.Add(hex)) return;
            outList.Add(pk);
        }
        foreach (var k in ReceiptKeys) Add(k);
        foreach (var lg in LogVkeys) Add(lg.PublicKey);
        foreach (var w in Witnesses) Add(w.PublicKey);
        return outList.ToArray();
    }
}

internal sealed class PolicyJson
{
    [JsonPropertyName("policy_version")]
    public uint PolicyVersion { get; set; }

    [JsonPropertyName("logs")]
    public List<LogEntryJson>? Logs { get; set; }

    [JsonPropertyName("witnesses")]
    public List<WitnessEntryJson>? Witnesses { get; set; }

    [JsonPropertyName("receipt_keys")]
    public List<string>? ReceiptKeys { get; set; }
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

        var seenLogs = new HashSet<string>();
        foreach (var lg in pj.Logs ?? [])
        {
            if (string.IsNullOrEmpty(lg.Origin))
                throw new FormatException("log origin must not be empty");
            if (!seenLogs.Add(lg.Origin))
                throw new FormatException($"duplicate log origin: {lg.Origin}");
            var pk = Crypto.DecodePublicKey32(lg.PublicKey);
            if (Crypto.IsZeroKey(pk))
                throw new FormatException($"log public_key for {lg.Origin} must not be all zeros");
            var keyId = Crypto.DecodeHex(lg.KeyId);
            if (keyId.Length != 4)
                throw new FormatException($"log key_id for {lg.Origin} must be 4 hex bytes");
            if (!Crypto.KeyIdEqual(keyId, Crypto.DeriveKeyId(lg.Origin, Crypto.PayloadTypeLog, pk)))
                throw new FormatException($"log key_id for {lg.Origin} does not match public_key");
            p.LogVkeys.Add(new LogVkey { Origin = lg.Origin, KeyId = keyId, PublicKey = pk });
        }

        var seenNames = new HashSet<string>();
        var seenKeys = new HashSet<string>();
        foreach (var w in pj.Witnesses ?? [])
        {
            if (string.IsNullOrEmpty(w.Name))
                throw new FormatException("witness name must not be empty");
            if (!seenNames.Add(w.Name))
                throw new FormatException($"duplicate witness name: {w.Name}");
            var pk = Crypto.DecodeWitnessPublicKey(w.VKey);
            if (Crypto.IsZeroKey(pk))
                throw new FormatException($"witness vkey for {w.Name} must not be all zeros");
            if (!seenKeys.Add(Crypto.BytesToHex(pk)))
                throw new FormatException($"duplicate witness public key for {w.Name}");
            p.Witnesses.Add(new WitnessPolicy { Name = w.Name, Operator = w.Operator, PublicKey = pk });
        }

        foreach (var entry in pj.ReceiptKeys ?? [])
        {
            var pk = Crypto.DecodePublicKey32(entry);
            if (Crypto.IsZeroKey(pk))
                throw new FormatException($"invalid receipt_keys entry: zero key");
            p.ReceiptKeys.Add(pk);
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
