using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace D2Note.Verify;

public sealed class ReceiptEnvelope
{
    [JsonPropertyName("alg")]
    public string Alg { get; set; } = "";

    [JsonPropertyName("kid")]
    public string Kid { get; set; } = "";

    [JsonPropertyName("payloadSha256")]
    public string PayloadSha256 { get; set; } = "";

    [JsonPropertyName("publicKeyHex")]
    public string PublicKeyHex { get; set; } = "";

    [JsonPropertyName("signatureHex")]
    public string SignatureHex { get; set; } = "";
}

public sealed class BundleVerification
{
    public bool MerkleVerified { get; set; }
    public bool ReceiptVerified { get; set; }
    public string TsaStatus { get; set; } = "";
}

public static class Bundle
{
    public static readonly byte[] ReceiptV12Domain = Encoding.ASCII.GetBytes("nexus-acp/receipt/v1.2\0");

    public static bool IsLowercaseHex(string s) =>
        s.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    public static byte[] MerkleLeafHash(byte[] leaf)
    {
        var input = new byte[1 + leaf.Length];
        input[0] = 0x00;
        Buffer.BlockCopy(leaf, 0, input, 1, leaf.Length);
        return SHA256.HashData(input);
    }

    public static byte[] MerkleNodeHash(byte[] left, byte[] right)
    {
        var input = new byte[1 + left.Length + right.Length];
        input[0] = 0x01;
        Buffer.BlockCopy(left, 0, input, 1, left.Length);
        Buffer.BlockCopy(right, 0, input, 1 + left.Length, right.Length);
        return SHA256.HashData(input);
    }

    public static bool VerifyInclusionRfc9162(
        byte[] leaf,
        ulong leafIndex,
        ulong treeSize,
        List<byte[]> proof,
        byte[] expectedRoot)
    {
        if (treeSize == 0 || leafIndex >= treeSize || expectedRoot.Length != 32)
            return false;
        var fn = leafIndex;
        var sn = treeSize - 1;
        var r = MerkleLeafHash(leaf);
        foreach (var p in proof)
        {
            if (sn == 0) return false;
            if ((fn & 1UL) == 1UL || fn == sn)
            {
                r = MerkleNodeHash(p, r);
                while (fn != 0 && (fn & 1UL) == 0UL)
                {
                    fn >>= 1;
                    sn >>= 1;
                }
            }
            else
            {
                r = MerkleNodeHash(r, p);
            }
            fn >>= 1;
            sn >>= 1;
        }
        return sn == 0 && r.AsSpan().SequenceEqual(expectedRoot);
    }

    public static List<byte[]> ParseInclusionProof(string raw)
    {
        var proof = new List<byte[]>();
        foreach (var line in raw.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0) continue;
            if (trimmed.Length != 64 || !IsLowercaseHex(trimmed))
                throw new FormatException("inclusion-proof.txt contains non-64-char lowercase hex sibling");
            proof.Add(Convert.FromHexString(trimmed));
        }
        return proof;
    }

    public static byte[] RebuildSignedReceiptLeaf(ReceiptEnvelope env, byte[] receiptCanonical)
    {
        var prefix = Encoding.UTF8.GetBytes(
            $"{{\"alg\":\"{env.Alg}\",\"kid\":\"{env.Kid}\",\"payloadSha256\":\"{env.PayloadSha256}\",\"publicKeyHex\":\"{env.PublicKeyHex}\",\"receipt\":"
        );
        var suffix = Encoding.UTF8.GetBytes($",\"signatureHex\":\"{env.SignatureHex}\"}}");
        var outBytes = new byte[prefix.Length + receiptCanonical.Length + suffix.Length];
        Buffer.BlockCopy(prefix, 0, outBytes, 0, prefix.Length);
        Buffer.BlockCopy(receiptCanonical, 0, outBytes, prefix.Length, receiptCanonical.Length);
        Buffer.BlockCopy(suffix, 0, outBytes, prefix.Length + receiptCanonical.Length, suffix.Length);
        return outBytes;
    }

    public static ReceiptEnvelope VerifyReceiptEnvelope(string envRaw, byte[] receiptCanonical, byte[][] trustedKeys)
    {
        ReceiptEnvelope? env;
        try
        {
            env = JsonSerializer.Deserialize<ReceiptEnvelope>(envRaw);
        }
        catch (Exception ex)
        {
            throw new FormatException($"receipt.envelope.json invalid JSON: {ex.Message}");
        }
        if (env is null)
            throw new FormatException("receipt.envelope.json invalid JSON: empty");
        if (env.Alg != "Ed25519")
            throw new FormatException($"receipt.envelope.json alg must be Ed25519, got \"{env.Alg}\"");
        if (env.Kid.Length != 16 || !IsLowercaseHex(env.Kid))
            throw new FormatException("receipt.envelope.json kid must be 16 lowercase hex characters");
        if (env.PayloadSha256.Length != 64 || !IsLowercaseHex(env.PayloadSha256))
            throw new FormatException("receipt.envelope.json payloadSha256 must be 64 lowercase hex characters");
        if (env.PublicKeyHex.Length != 64 || !IsLowercaseHex(env.PublicKeyHex))
            throw new FormatException("receipt.envelope.json publicKeyHex must be 64 lowercase hex characters");
        if (env.SignatureHex.Length != 128 || !IsLowercaseHex(env.SignatureHex))
            throw new FormatException("receipt.envelope.json signatureHex must be 128 lowercase hex characters");

        var actualHash = Convert.ToHexStringLower(SHA256.HashData(receiptCanonical));
        if (actualHash != env.PayloadSha256)
            throw new InvalidOperationException($"receipt.canonical.json hash {actualHash} differs from envelope payloadSha256 {env.PayloadSha256}");

        var pubKey = Convert.FromHexString(env.PublicKeyHex);
        if (pubKey.Length != 32 || Crypto.IsZeroKey(pubKey))
            throw new InvalidOperationException("receipt.envelope.json publicKeyHex is invalid or all-zero");
        if (trustedKeys == null || trustedKeys.Length == 0)
            throw new InvalidOperationException("receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)");
        if (!trustedKeys.Any(pk => pk.AsSpan().SequenceEqual(pubKey)))
            throw new InvalidOperationException("receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys");
        var expectedKid = Convert.ToHexStringLower(SHA256.HashData(pubKey)[..8]);
        if (expectedKid != env.Kid)
            throw new InvalidOperationException($"receipt.envelope.json kid {env.Kid} differs from SHA-256(publicKey)[:8] {expectedKid}");

        var sig = Convert.FromHexString(env.SignatureHex);
        var msg = new byte[ReceiptV12Domain.Length + receiptCanonical.Length];
        Buffer.BlockCopy(ReceiptV12Domain, 0, msg, 0, ReceiptV12Domain.Length);
        Buffer.BlockCopy(receiptCanonical, 0, msg, ReceiptV12Domain.Length, receiptCanonical.Length);
        if (!Crypto.VerifyEd25519($"receipt:{env.Kid}", sig, msg, pubKey))
            throw new InvalidOperationException("receipt Ed25519 signature invalid");
        return env;
    }

    public static (BundleVerification Result, int ExitCode, string? Error) VerifyBundleArtifacts(
        string bundleDir,
        ulong leafIndex,
        ulong treeSize,
        byte[] root,
        byte[][]? trustedKeys = null)
    {
        var res = new BundleVerification { TsaStatus = "absent" };
        var envPath = Path.Combine(bundleDir, "receipt.envelope.json");
        var recPath = Path.Combine(bundleDir, "receipt.canonical.json");
        var leafPath = Path.Combine(bundleDir, "receipt.leaf.canonical.json");
        var proofPath = Path.Combine(bundleDir, "inclusion-proof.txt");

        var hasEnv = File.Exists(envPath);
        var hasRec = File.Exists(recPath);
        var hasLeaf = File.Exists(leafPath);
        var hasProof = File.Exists(proofPath);

        byte[]? rebuiltLeaf = null;
        if (hasEnv || hasRec)
        {
            if (!(hasEnv && hasRec))
                return (res, Quorum.ExitFormat, "bundle must contain both receipt.envelope.json and receipt.canonical.json");
            try
            {
                var recRaw = File.ReadAllBytes(recPath);
                var env = VerifyReceiptEnvelope(File.ReadAllText(envPath), recRaw, trustedKeys ?? []);
                rebuiltLeaf = RebuildSignedReceiptLeaf(env, recRaw);
                res.ReceiptVerified = true;
            }
            catch (FormatException ex)
            {
                return (res, Quorum.ExitFormat, ex.Message);
            }
            catch (InvalidOperationException ex)
            {
                var msg = ex.Message;
                var code = msg.Contains("not trusted") || msg.Contains("no trust keys provided") ? Quorum.ExitPolicy : Quorum.ExitCrypto;
                return (res, code, msg);
            }
            catch (Exception ex)
            {
                return (res, Quorum.ExitCrypto, ex.Message);
            }
        }

        if (hasLeaf || hasProof)
        {
            if (!hasProof)
                return (res, Quorum.ExitFormat, "bundle has receipt.leaf.canonical.json without inclusion-proof.txt");
            byte[] leafBytes;
            if (hasLeaf)
            {
                leafBytes = File.ReadAllBytes(leafPath);
                if (rebuiltLeaf is not null && !rebuiltLeaf.AsSpan().SequenceEqual(leafBytes))
                    return (res, Quorum.ExitCrypto, "rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json");
            }
            else if (rebuiltLeaf is not null)
            {
                leafBytes = rebuiltLeaf;
            }
            else
            {
                return (res, Quorum.ExitFormat, "bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope");
            }

            List<byte[]> proof;
            try
            {
                proof = ParseInclusionProof(File.ReadAllText(proofPath));
            }
            catch (FormatException ex)
            {
                return (res, Quorum.ExitFormat, ex.Message);
            }
            if (!VerifyInclusionRfc9162(leafBytes, leafIndex, treeSize, proof, root))
                return (res, Quorum.ExitCrypto, "Merkle inclusion proof verification failed");
            res.MerkleVerified = true;
        }

        var (tsaStatus, tsaCode, tsaErr) = Tsa.VerifyBundleTsaTokens(bundleDir, root);
        if (tsaErr is not null)
            return (res, tsaCode, tsaErr);
        res.TsaStatus = tsaStatus;

        return (res, 0, null);
    }
}
