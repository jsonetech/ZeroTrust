using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace D2Note.Verify;

public static class Crypto
{
    public const char EmDash = '\u2014';
    public const int Ed25519PublicKeySize = 32;
    public const int Ed25519SignatureSize = 64;
    public const int Ed25519CosigPayloadSize = 4 + 8 + Ed25519SignatureSize; // 76
    public const int LogSignaturePayloadSize = 68;
    public const int MlDsa44PublicKeySize = 1312;
    public const int MlDsa44SignatureSize = 2420;
    public const int MlDsa44PayloadSize = 4 + 8 + MlDsa44SignatureSize; // 2432
    public const string CosignatureDomain = "cosignature/v1";

    public const byte PayloadTypeLog = 0x01;
    public const byte PayloadTypeEd25519 = 0x04;
    public const byte PayloadTypeMlDsa44 = 0x06;

    private static readonly Regex Base64Regex = new(@"^[A-Za-z0-9+/]+={0,2}$", RegexOptions.Compiled);
    private static readonly Regex HexRegex = new(@"^[0-9a-fA-F]*$", RegexOptions.Compiled);

    public static byte[] DeriveKeyId(string name, byte typ, byte[] publicKey)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name);
        var input = new byte[nameBytes.Length + 2 + publicKey.Length];
        Buffer.BlockCopy(nameBytes, 0, input, 0, nameBytes.Length);
        input[nameBytes.Length] = 0x0A;
        input[nameBytes.Length + 1] = typ;
        Buffer.BlockCopy(publicKey, 0, input, nameBytes.Length + 2, publicKey.Length);
        var hash = SHA256.HashData(input);
        return hash[..4];
    }

    public static bool KeyIdEqual(byte[] got, byte[] expected) =>
        got.Length == 4 && expected.Length == 4 && CryptographicOperations.FixedTimeEquals(got, expected);

    public static bool IsZeroKey(byte[] pub)
    {
        byte acc = 0;
        foreach (var b in pub) acc |= b;
        return acc == 0;
    }

    public static byte[] BuildCosignatureMessage(ulong timestamp, byte[] canonicalText)
    {
        var prefix = Encoding.UTF8.GetBytes($"{CosignatureDomain}\ntime {timestamp}\n");
        var outBytes = new byte[prefix.Length + canonicalText.Length];
        Buffer.BlockCopy(prefix, 0, outBytes, 0, prefix.Length);
        Buffer.BlockCopy(canonicalText, 0, outBytes, prefix.Length, canonicalText.Length);
        return outBytes;
    }

    public static ulong ReadUInt64BE(byte[] bytes, int offset)
    {
        ulong val = 0;
        for (var i = 0; i < 8; i++)
            val = (val << 8) | bytes[offset + i];
        return val;
    }

    public static byte[] DecodeBase64Strict(string b64)
    {
        if (string.IsNullOrEmpty(b64) || b64.Any(char.IsWhiteSpace))
            throw new FormatException("invalid base64: empty or contains whitespace");
        if (b64.Length % 4 != 0 || !Base64Regex.IsMatch(b64))
            throw new FormatException("invalid base64: bad characters or padding");

        var raw = Convert.FromBase64String(b64);
        if (Convert.ToBase64String(raw) != b64)
            throw new FormatException("invalid base64: non-canonical padding");
        return raw;
    }

    public static byte[] DecodeHex(string hexStr)
    {
        if (hexStr.Length % 2 != 0 || !HexRegex.IsMatch(hexStr))
            throw new FormatException("invalid hex string");
        return Convert.FromHexString(hexStr);
    }

    public static string BytesToHex(byte[] bytes) => Convert.ToHexStringLower(bytes);

    public static byte[] DecodePublicKey32(string val)
    {
        try
        {
            var b = DecodeHex(val);
            if (b.Length == Ed25519PublicKeySize) return b;
        }
        catch { }

        try
        {
            var b = DecodeBase64Strict(val);
            if (b.Length == Ed25519PublicKeySize) return b;
        }
        catch { }

        throw new FormatException("public key must be 32 bytes in hex or base64 C2SP");
    }

    public static byte[] DecodeWitnessPublicKey(string val)
    {
        try
        {
            var b = DecodeHex(val);
            if (b.Length == Ed25519PublicKeySize || b.Length == MlDsa44PublicKeySize) return b;
        }
        catch { }

        try
        {
            var b = DecodeBase64Strict(val);
            if (b.Length == Ed25519PublicKeySize || b.Length == MlDsa44PublicKeySize) return b;
        }
        catch { }

        throw new FormatException("witness public key must be Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes) in hex or base64");
    }

    public static byte ClassifyPayload(byte[] payload) => payload.Length switch
    {
        LogSignaturePayloadSize => PayloadTypeLog,
        Ed25519CosigPayloadSize => PayloadTypeEd25519,
        MlDsa44PayloadSize => PayloadTypeMlDsa44,
        _ => throw new FormatException($"payload length not supported: {payload.Length}")
    };

    public static void ValidateWitnessId(string wid)
    {
        if (string.IsNullOrEmpty(wid))
            throw new FormatException("witness_id empty");
        if (wid.Any(c => c is ' ' or '\t' or '\r' or '\n'))
            throw new FormatException("witness_id contains whitespace");
    }

    public static bool VerifyEd25519(string witnessId, byte[] signature, byte[] message, byte[] publicKey)
    {
        if (publicKey.Length != Ed25519PublicKeySize)
            throw new FormatException($"key for {witnessId} is not 32 bytes");
        if (signature.Length != Ed25519SignatureSize)
            return false;

        try
        {
            var pk = new Ed25519PublicKeyParameters(publicKey, 0);
            var signer = new Ed25519Signer();
            signer.Init(false, pk);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }

    public static bool VerifyMlDsa44(string witnessId, byte[] signature, byte[] message, byte[] publicKey)
    {
        if (signature.Length != MlDsa44SignatureSize)
            throw new FormatException($"ML-DSA-44 signature for {witnessId} is not {MlDsa44SignatureSize} bytes");
        if (publicKey.Length != MlDsa44PublicKeySize)
            return false;

        try
        {
            var pk = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, publicKey);
            var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: true);
            signer.Init(false, pk);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }
}
