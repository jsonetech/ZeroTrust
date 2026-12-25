using System.Text.Json;
using D2Note.Verify;
using Xunit;

namespace D2Note.Verify.Tests;

public class D2NoteTests
{
    private static JsonDocument LoadManifest()
    {
        var dir = AppContext.BaseDirectory;
        var candidate = Path.GetFullPath(Path.Combine(dir, "..", "..", "..", "..", "testdata", "vectors", "manifest.json"));
        return JsonDocument.Parse(File.ReadAllText(candidate));
    }

    [Fact]
    public void KeyIdAndBase64C2SPMatch()
    {
        using var doc = LoadManifest();
        var keys = doc.RootElement.GetProperty("keys");
        var mlPub = Crypto.DecodeWitnessPublicKey(keys.GetProperty("witness_ml_pub_hex").GetString()!);
        Assert.Equal(1312, mlPub.Length);
        Assert.Equal(
            keys.GetProperty("witness_ml_key_id_hex").GetString(),
            Crypto.BytesToHex(Crypto.DeriveKeyId("w-mldsa", 0x06, mlPub)));

        var ed2Hex = Crypto.DecodeWitnessPublicKey(keys.GetProperty("witness_ed2_pub_hex").GetString()!);
        var ed2B64 = Crypto.DecodeWitnessPublicKey(keys.GetProperty("witness_ed2_pub_b64").GetString()!);
        Assert.Equal(ed2Hex, ed2B64);
    }

    public static IEnumerable<object[]> VectorCases()
    {
        using var doc = LoadManifest();
        foreach (var tc in doc.RootElement.GetProperty("cases").EnumerateArray())
        {
            yield return [tc.GetProperty("id").GetString()!, tc.GetRawText()];
        }
    }

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void SharedVector(string id, string rawCase)
    {
        using var doc = JsonDocument.Parse(rawCase);
        var tc = doc.RootElement;
        var noteText = tc.GetProperty("note_text").GetString()!;
        var keysProvided = tc.GetProperty("keys_provided").GetBoolean();
        var expectOk = tc.GetProperty("expect_ok").GetBoolean();
        var expectStatus = tc.GetProperty("expect_status").GetString()!;
        var expectExit = tc.GetProperty("expect_exit").GetInt32();

        Policy? policy = null;
        if (tc.TryGetProperty("policy", out var polEl) && polEl.ValueKind != JsonValueKind.Null)
        {
            policy = PolicyLoader.ParseJson(polEl.GetRawText());
        }

        try
        {
            var note = Parser.ParseNoteD2(noteText);
            if (note.IsLegacy)
            {
                Assert.False(expectOk, id);
                Assert.Equal(expectExit, Quorum.ExitQuorum);
                return;
            }
            var lines = Parser.SplitNoteLines(noteText);
            var sigLines = lines.Length > 3 ? lines[3..] : [];
            Parser.ProcessSignatures(note, sigLines, policy);
            var verdict = Quorum.Verify(note, policy, note.LogSignatureVerified, keysProvided);
            Assert.Equal(expectOk, verdict.Ok);
            Assert.Equal(expectStatus, verdict.Status);
            Assert.Equal(expectExit, verdict.ExitCode);
        }
        catch (Exception ex)
        {
            Assert.False(expectOk, $"{id}: unexpected exception {ex.Message}");
            Assert.Equal("FAIL", expectStatus);
            Assert.Equal(expectExit, Quorum.ClassifyError(ex.Message));
        }
    }
}
