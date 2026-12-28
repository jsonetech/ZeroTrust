using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using D2Note.Verify;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace D2Note.McpServer.Tests;

/// <summary>
/// Deterministic fixtures (same approach as the Python/TypeScript MCP tests):
/// Ed25519 keys derived from SHA-256 seeds, real cosignatures, a real retention
/// seal, and tampered variants for the negative vectors.
/// </summary>
internal static class Fixtures
{
    public const string ValidRoot = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    public const string Origin = "zt-checkpoint-log/v1";
    public const ulong Timestamp = 1700000000;

    public static readonly byte[] ValidRootBytes = Convert.FromHexString(ValidRoot);
    public static readonly string RootB64 = Convert.ToBase64String(ValidRootBytes);

    public static readonly byte[] PrivW1 = SHA256.HashData(Encoding.UTF8.GetBytes("test-witness-w1"));
    public static readonly byte[] PrivW2 = SHA256.HashData(Encoding.UTF8.GetBytes("test-witness-w2"));

    public static byte[] PubFromSeed(byte[] seed) =>
        new Ed25519PrivateKeyParameters(seed).GeneratePublicKey().GetEncoded();

    public static readonly byte[] PubW1 = PubFromSeed(PrivW1);
    public static readonly byte[] PubW2 = PubFromSeed(PrivW2);
    public static readonly string PubW1Hex = Convert.ToHexStringLower(PubW1);
    public static readonly string PubW2Hex = Convert.ToHexStringLower(PubW2);

    private static readonly UTF8Encoding NoBomUtf8 = new(encoderShouldEmitUTF8Identifier: false);

    public static string TmpDir() =>
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "d2note-mcp-tests-" + Guid.NewGuid())).FullName;

    // ------------------------------------------------------------------
    // Notes
    // ------------------------------------------------------------------

    public static byte[] CanonicalText(string origin = Origin) =>
        Encoding.UTF8.GetBytes($"{origin}\n3\n{RootB64}\n");

    /// <summary>Real Ed25519 cosignature line: keyId[4] || ts[8] || sig[64] = 76 bytes.</summary>
    public static string CosigLine(string wid, byte[] seed, byte[] canonical, ulong ts = Timestamp)
    {
        var priv = new Ed25519PrivateKeyParameters(seed);
        var pub = priv.GeneratePublicKey().GetEncoded();
        var keyId = Crypto.DeriveKeyId(wid, Crypto.PayloadTypeEd25519, pub);
        var msg = Crypto.BuildCosignatureMessage(ts, canonical);
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(msg, 0, msg.Length);
        var sig = signer.GenerateSignature();

        var payload = new byte[4 + 8 + sig.Length];
        Buffer.BlockCopy(keyId, 0, payload, 0, 4);
        var tsBytes = BitConverter.GetBytes(ts);
        if (BitConverter.IsLittleEndian)
            Array.Reverse(tsBytes);
        Buffer.BlockCopy(tsBytes, 0, payload, 4, 8);
        Buffer.BlockCopy(sig, 0, payload, 12, sig.Length);
        return $"\u2014 {wid} {Convert.ToBase64String(payload)}";
    }

    /// <summary>D2 note with two real Ed25519 cosignatures.</summary>
    public static string ValidNote(string origin = Origin)
    {
        var canonical = CanonicalText(origin);
        return $"{origin}\n3\n{RootB64}\n\n" +
               $"{CosigLine("w1", PrivW1, canonical)}\n" +
               $"{CosigLine("w2", PrivW2, canonical)}\n";
    }

    /// <summary>Parseable note with 76-byte all-zero cosignatures (never verifiable).</summary>
    public static string ZeroSigNote(string origin = Origin)
    {
        var payload64 = Convert.ToBase64String(new byte[76]);
        return $"{origin}\n3\n{RootB64}\n\n\u2014 w1 {payload64}\n\u2014 w2 {payload64}\n";
    }

    /// <summary>
    /// Cosignatures with real key_ids and timestamps but corrupted signatures:
    /// verification fails without a key_id mismatch (exercises the fail-open
    /// guard instead of the crypto error).
    /// </summary>
    public static string TamperedSigNote(string origin = Origin)
    {
        var lines = new List<string>();
        foreach (var (wid, seed) in new[] { ("w1", PrivW1), ("w2", PrivW2) })
        {
            var priv = new Ed25519PrivateKeyParameters(seed);
            var pub = priv.GeneratePublicKey().GetEncoded();
            var keyId = Crypto.DeriveKeyId(wid, Crypto.PayloadTypeEd25519, pub);
            var msg = Crypto.BuildCosignatureMessage(Timestamp, CanonicalText(origin));
            var signer = new Ed25519Signer();
            signer.Init(true, priv);
            signer.BlockUpdate(msg, 0, msg.Length);
            var sig = signer.GenerateSignature();
            sig[0] ^= 0xFF; // corrupt the signature only; key_id and ts stay intact

            var payload = new byte[4 + 8 + sig.Length];
            Buffer.BlockCopy(keyId, 0, payload, 0, 4);
            var tsBytes = BitConverter.GetBytes(Timestamp);
            if (BitConverter.IsLittleEndian)
                Array.Reverse(tsBytes);
            Buffer.BlockCopy(tsBytes, 0, payload, 4, 8);
            Buffer.BlockCopy(sig, 0, payload, 12, sig.Length);
            lines.Add($"\u2014 {wid} {Convert.ToBase64String(payload)}");
        }
        return $"{origin}\n3\n{RootB64}\n\n" + string.Join("\n", lines) + "\n";
    }

    /// <summary>Write a minimal checkpoint bundle directory.</summary>
    public static void MakeBundle(string dir, string note)
    {
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "checkpoint.json"),
            $$"""{"root":"{{ValidRoot}}","tree_size":3,"leaf_index":0}""", NoBomUtf8);
        File.WriteAllBytes(Path.Combine(dir, "root.bin"), ValidRootBytes);
        File.WriteAllText(Path.Combine(dir, "checkpoint.note"), note, NoBomUtf8);
    }

    // ------------------------------------------------------------------
    // Evidence packs
    // ------------------------------------------------------------------

    /// <summary>Valid evidence-pack manifest (compact JSON, insertion-ordered).</summary>
    public static string ValidManifestJson()
    {
        var manifest = new JsonObject
        {
            ["schemaVersion"] = "1.0",
            ["system"] = new JsonObject
            {
                ["systemId"] = "test-system",
                ["version"] = "1.0",
                ["name"] = "Test System",
                ["role"] = "provider",
                ["riskTier"] = "minimal",
                ["retentionClass"] = "six_months",
            },
            ["retention"] = new JsonObject
            {
                ["systemId"] = "test-system",
                ["retentionClass"] = "six_months",
                ["minRetainUntilUnix"] = 2000000000,
            },
            ["retentionSealReceiptId"] = "seal-1",
            ["complianceArticles"] = new JsonArray("art.9"),
            ["envelopes"] = new JsonArray(),
            ["testReports"] = new JsonArray(),
            ["exportedAtUnix"] = 1700000000,
        };
        return manifest.ToJsonString();
    }

    /// <summary>Real Ed25519 retention seal over the canonical manifest bytes.</summary>
    public static JsonObject SealFor(byte[] manifestCanon, byte[] seed, string receiptId = "seal-1")
    {
        var priv = new Ed25519PrivateKeyParameters(seed);
        var pub = priv.GeneratePublicKey().GetEncoded();
        var kid = Convert.ToHexStringLower(SHA256.HashData(pub)[..8]);

        var msg = new byte[Bundle.ReceiptV12Domain.Length + manifestCanon.Length];
        Buffer.BlockCopy(Bundle.ReceiptV12Domain, 0, msg, 0, Bundle.ReceiptV12Domain.Length);
        Buffer.BlockCopy(manifestCanon, 0, msg, Bundle.ReceiptV12Domain.Length, manifestCanon.Length);
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(msg, 0, msg.Length);
        var sig = signer.GenerateSignature();

        return new JsonObject
        {
            ["receiptId"] = receiptId,
            ["alg"] = "Ed25519",
            ["kid"] = kid,
            ["payloadSha256"] = Convert.ToHexStringLower(SHA256.HashData(manifestCanon)),
            ["publicKeyHex"] = Convert.ToHexStringLower(pub),
            ["signatureHex"] = Convert.ToHexStringLower(sig),
        };
    }

    /// <summary>Write an evidence pack directory; returns the canonical manifest bytes.</summary>
    public static byte[] MakePack(string dir, string manifestJson, JsonObject? seal)
    {
        Directory.CreateDirectory(dir);
        var canon = Encoding.UTF8.GetBytes(manifestJson);
        File.WriteAllBytes(Path.Combine(dir, "manifest.json"), canon);
        if (seal is not null)
            File.WriteAllText(Path.Combine(dir, "retentionSeal.json"), seal.ToJsonString(), NoBomUtf8);
        return canon;
    }

    /// <summary>Write a witness/trust keys directory of .hex files.</summary>
    public static string WriteKeysDir(string dir, params (string name, string hexKey)[] keys)
    {
        Directory.CreateDirectory(dir);
        foreach (var (name, hexKey) in keys)
            File.WriteAllText(Path.Combine(dir, $"{name}.hex"), hexKey, NoBomUtf8);
        return dir;
    }
}
