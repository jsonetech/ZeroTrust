using System.Text;

namespace D2Note.Verify;

public sealed class LogSignature
{
    public required string WitnessId { get; init; }
    public required byte[] KeyId { get; init; }
    public required byte[] Signature { get; init; }
}

public sealed class Cosignature
{
    public required string WitnessId { get; init; }
    public required byte Type { get; init; }
    public byte[]? KeyId { get; init; }
    public byte[]? Timestamp { get; init; }
    public required byte[] Signature { get; init; }
    public required byte[] Payload { get; init; }
    public bool Verified { get; init; }
}

public sealed class CheckpointNote
{
    public string Origin { get; set; } = "";
    public ulong TreeSize { get; set; }
    public byte[] Root { get; set; } = [];
    public byte[] CanonicalText { get; set; } = [];
    public LogSignature? LogSignature { get; set; }
    public bool LogSignatureVerified { get; set; }
    public List<Cosignature> Cosignatures { get; } = [];
    public bool IsLegacy { get; set; }
    public int OperatorsDistinctCount { get; set; }
    public int VerifiedOperatorsCount { get; set; }

    public int DistinctCosignatures() =>
        OperatorsDistinctCount > 0 || Cosignatures.Count == 0
            ? OperatorsDistinctCount
            : Cosignatures
                .Where(c => c.Type is Crypto.PayloadTypeEd25519 or Crypto.PayloadTypeMlDsa44)
                .Select(c => c.WitnessId)
                .Distinct()
                .Count();

    public int VerifiedCosignatures() => VerifiedOperatorsCount;
}

public static class Parser
{
    public static string NormalizeLineEndings(string text) =>
        text.Replace("\r\n", "\n").Replace("\r", "\n");

    public static string[] SplitNoteLines(string text)
    {
        var normalized = NormalizeLineEndings(text);
        var list = normalized.Split('\n').ToList();
        if (list.Count > 0 && list[^1] == "")
            list.RemoveAt(list.Count - 1);
        return [.. list];
    }

    public static CheckpointNote ParseNoteD2(string text)
    {
        var lines = SplitNoteLines(text);
        if (lines.Length < 3)
            throw new FormatException("checkpoint.note is truncated");

        var origin = lines[0];
        var treeSizeStr = lines[1];
        var rootB64 = lines[2];

        var note = new CheckpointNote();
        if (origin.StartsWith("nexus-zt.tlog/v1/", StringComparison.Ordinal))
        {
            note.IsLegacy = true;
            note.Origin = origin;
            return note;
        }
        note.Origin = origin;

        if (string.IsNullOrEmpty(treeSizeStr))
            throw new FormatException("checkpoint.note tree_size is empty");
        if (!treeSizeStr.All(c => c is >= '0' and <= '9'))
            throw new FormatException("checkpoint.note tree_size is not a decimal u64");
        if (treeSizeStr.Length > 1 && treeSizeStr[0] == '0')
            throw new FormatException("checkpoint.note tree_size has leading zeros");
        if (!ulong.TryParse(treeSizeStr, out var treeSize))
            throw new FormatException("checkpoint.note tree_size overflows u64");
        note.TreeSize = treeSize;

        byte[] rootBytes;
        try
        {
            rootBytes = Crypto.DecodeBase64Strict(rootB64);
        }
        catch (Exception ex)
        {
            throw new FormatException($"checkpoint.note root_b64 is not valid base64: {ex.Message}");
        }
        if (rootBytes.Length != 32)
            throw new FormatException("checkpoint.note root_b64 does not decode to 32 bytes");
        note.Root = rootBytes;
        note.CanonicalText = Encoding.UTF8.GetBytes($"{origin}\n{treeSizeStr}\n{rootB64}\n");
        return note;
    }

    public static void ProcessSignatures(CheckpointNote note, string[] sigLines, Policy? policy)
    {
        if (sigLines.Length == 0) return;

        if (!string.IsNullOrWhiteSpace(sigLines[0]))
            throw new FormatException("checkpoint.note requires a blank line before the signature lines");

        var seenWitnesses = new HashSet<string>();
        var seenOperators = new HashSet<string>();
        var verifiedOperators = new HashSet<string>();
        var seenLogSig = false;

        for (var i = 1; i < sigLines.Length; i++)
        {
            var line = sigLines[i];
            if (line == "")
                throw new FormatException("blank line inside signature section");
            if (line.Length < 2 || line[0] != Crypto.EmDash || line[1] != ' ')
                throw new FormatException($"invalid D2 signature line '{line}'");

            var rest = line[2..];
            var idx = rest.IndexOf(' ');
            if (idx < 0)
                throw new FormatException($"invalid D2 signature line '{line}'");

            var wid = rest[..idx];
            var b64 = rest[(idx + 1)..];
            try
            {
                Crypto.ValidateWitnessId(wid);
            }
            catch
            {
                throw new FormatException($"invalid D2 signature line '{line}'");
            }

            byte[] payload;
            try
            {
                payload = Crypto.DecodeBase64Strict(b64);
            }
            catch (Exception ex)
            {
                throw new FormatException($"signature payload of {wid} is not base64: {ex.Message}");
            }

            byte typ;
            try
            {
                typ = Crypto.ClassifyPayload(payload);
            }
            catch
            {
                throw new FormatException($"invalid D2 signature line '{line}'");
            }

            if (typ == Crypto.PayloadTypeLog)
            {
                if (wid != note.Origin)
                    throw new FormatException("log signature witness_id does not match origin");
                if (seenLogSig) continue;
                seenLogSig = true;

                var keyId = payload[..4];
                var sig = payload[4..68];
                if (policy is not null)
                {
                    var logVkey = policy.LogVkeyForOrigin(note.Origin)
                        ?? throw new InvalidOperationException($"log signature required but no log key declared in policy for origin {note.Origin}");
                    var expectedKeyId = Crypto.DeriveKeyId(wid, Crypto.PayloadTypeLog, logVkey.PublicKey);
                    if (!Crypto.KeyIdEqual(keyId, expectedKeyId))
                        throw new InvalidOperationException($"log signature key_id mismatch for origin {note.Origin}");
                    if (!Crypto.VerifyEd25519(wid, sig, note.CanonicalText, logVkey.PublicKey))
                        throw new InvalidOperationException($"log signature invalid for origin {note.Origin}");
                    note.LogSignatureVerified = true;
                }

                note.LogSignature = new LogSignature { WitnessId = wid, KeyId = keyId, Signature = sig };
            }
            else if (typ == Crypto.PayloadTypeEd25519)
            {
                if (!seenWitnesses.Add(wid)) continue;
                var declaredOp = policy?.OperatorForWitness(wid) ?? "";
                var op = declaredOp != "" ? declaredOp : wid;
                seenOperators.Add(op);

                var keyId = payload[..4];
                var tsBytes = payload[4..12];
                var ts = Crypto.ReadUInt64BE(payload, 4);
                var sig = payload[12..76];
                var msg = Crypto.BuildCosignatureMessage(ts, note.CanonicalText);

                var verified = false;
                var pubKey = policy?.WitnessPublicKey(wid);
                if (pubKey is not null)
                {
                    var expectedKeyId = Crypto.DeriveKeyId(wid, Crypto.PayloadTypeEd25519, pubKey);
                    if (!Crypto.KeyIdEqual(keyId, expectedKeyId))
                        throw new InvalidOperationException($"cosignature key_id mismatch for {wid}");
                    verified = Crypto.VerifyEd25519(wid, sig, msg, pubKey);
                }
                if (verified) verifiedOperators.Add(op);

                note.Cosignatures.Add(new Cosignature
                {
                    WitnessId = wid,
                    Type = Crypto.PayloadTypeEd25519,
                    KeyId = keyId,
                    Timestamp = tsBytes,
                    Signature = sig,
                    Payload = payload,
                    Verified = verified
                });
            }
            else if (typ == Crypto.PayloadTypeMlDsa44)
            {
                if (!seenWitnesses.Add(wid)) continue;
                var declaredOp = policy?.OperatorForWitness(wid) ?? "";
                var op = declaredOp != "" ? declaredOp : wid;
                seenOperators.Add(op);

                var keyId = payload[..4];
                var tsBytes = payload[4..12];
                var ts = Crypto.ReadUInt64BE(payload, 4);
                var sig = payload[12..(12 + Crypto.MlDsa44SignatureSize)];
                var msg = Crypto.BuildCosignatureMessage(ts, note.CanonicalText);

                var verified = false;
                var pubKey = policy?.WitnessPublicKey(wid);
                if (pubKey is not null)
                {
                    var expectedKeyId = Crypto.DeriveKeyId(wid, Crypto.PayloadTypeMlDsa44, pubKey);
                    if (!Crypto.KeyIdEqual(keyId, expectedKeyId))
                        throw new InvalidOperationException($"cosignature key_id mismatch for {wid}");
                    verified = Crypto.VerifyMlDsa44(wid, sig, msg, pubKey);
                }
                if (verified) verifiedOperators.Add(op);

                note.Cosignatures.Add(new Cosignature
                {
                    WitnessId = wid,
                    Type = Crypto.PayloadTypeMlDsa44,
                    KeyId = keyId,
                    Timestamp = tsBytes,
                    Signature = sig,
                    Payload = payload,
                    Verified = verified
                });
            }
        }

        note.OperatorsDistinctCount = seenOperators.Count;
        note.VerifiedOperatorsCount = verifiedOperators.Count;
    }
}
