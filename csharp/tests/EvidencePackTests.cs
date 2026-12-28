// SPDX-License-Identifier: Apache-2.0
using System.Text;
using System.Text.Json;
using D2Note.Verify;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace D2Note.Verify.Tests;

public sealed class EvidencePackTests
{
    [Fact]
    public void AcceptsWrappedManifestAndReportsDriftWarning()
    {
        var raw = Encoding.UTF8.GetBytes("""
        {
          "manifest": {
            "schemaVersion": "1.0",
            "system": {
              "systemId": "sys-credit-01",
              "version": "1.0.0",
              "name": "Credit Scorer",
              "role": "provider",
              "riskTier": "high_risk_annex_iii",
              "retentionClass": "ten_years",
              "blockedDeploy": false
            },
            "retention": {
              "systemId": "sys-credit-01",
              "retentionClass": "ten_years",
              "minRetainUntilUnix": 2100000000,
              "updatedAtUnix": 1766680000
            },
            "envelopes": [
              {"receiptId": "r-env-1", "payload": {"envelopeId": "env-1", "systemId": "sys-credit-01", "baselineMetricBps": 9000, "allowedMetricDeltaBps": 200}}
            ],
            "testReports": [
              {"receiptId": "r-rep-1", "payload": {"systemId": "sys-credit-01", "envelopeId": "env-1", "suiteId": "suite-a", "withinEnvelope": false}}
            ],
            "complianceArticles": ["EP-INVENTORY", "EP-TRACEABILITY", "EP-OVERSIGHT", "EP-RETENTION"],
            "retentionSealReceiptId": "r-seal-1",
            "exportedAtUnix": 1766680000
          }
        }
        """);
        var verdict = EvidencePack.VerifyEvidencePack(EvidencePack.ParseEvidencePack(raw));
        Assert.True(verdict.Ok);
        Assert.Equal(1, verdict.OutOfEnvelopeCount);
        Assert.Single(verdict.Warnings);
    }

    [Fact]
    public void RejectsProfilingExemptionAndShortRetention()
    {
        var raw = Encoding.UTF8.GetBytes("""
        {
          "schemaVersion": "1.0",
          "system": {
            "systemId": "sys-bad",
            "version": "1.0.0",
            "name": "Bad System",
            "role": "provider",
            "riskTier": "high_risk_annex_iii",
            "retentionClass": "ten_years",
            "blockedDeploy": false,
            "assessment6_3": { "performsProfiling": true, "exemption": "narrow_procedural_task6_3a" }
          },
          "retention": {
            "systemId": "sys-other",
            "retentionClass": "ten_years",
            "minRetainUntilUnix": 1700000000,
            "updatedAtUnix": 1700000000
          },
          "envelopes": [],
          "testReports": [],
          "complianceArticles": [],
          "retentionSealReceiptId": "",
          "exportedAtUnix": 1766680000
        }
        """);
        var verdict = EvidencePack.VerifyEvidencePack(EvidencePack.ParseEvidencePack(raw));
        Assert.False(verdict.Ok);
        Assert.True(verdict.Errors.Count >= 4);
    }

    [Fact]
    public void StrictRequiresTrustKeysExit18()
    {
        var manifest = ValidManifest();
        var canon = CanonicalBytes(manifest);
        var (code, err) = EvidencePack.VerifyRetentionSeal(manifest, null, canon, Array.Empty<byte[]>());
        Assert.Equal(18, code);
        Assert.NotNull(err);
    }

    [Fact]
    public void StrictValidSealOk()
    {
        var (priv, pub, kid) = GenerateEd25519();
        var trusted = new byte[][] { pub };
        var manifest = ValidManifest();
        manifest.TryGetProperty("retentionSealReceiptId", out var sealId);
        var seal = SignSeal(manifest, priv, pub, kid, sealId.GetString()!);
        var canon = CanonicalBytes(manifest);
        var (code, err) = EvidencePack.VerifyRetentionSeal(manifest, seal, canon, trusted);
        Assert.Equal(0, code);
        Assert.Null(err);

        var verdict = EvidencePack.VerifyEvidencePackStrict(manifest, seal, canon, trusted, allowUnverified: false);
        Assert.True(verdict.Ok);
        Assert.Equal("OK", verdict.Status);
        Assert.Equal(0, verdict.ExitCode);
    }

    [Fact]
    public void StrictAllowUnverifiedUnverified()
    {
        var (_, pub, kid) = GenerateEd25519();
        var trusted = new byte[][] { pub };
        var manifest = ValidManifest();
        var canon = CanonicalBytes(manifest);
        var verdict = EvidencePack.VerifyEvidencePackStrict(manifest, null, canon, trusted, allowUnverified: true);
        Assert.False(verdict.Ok);
        Assert.Equal("UNVERIFIED", verdict.Status);
        Assert.Equal(18, verdict.ExitCode);
    }

    [Fact]
    public void StrictTamperedManifestExit10()
    {
        var (priv, pub, kid) = GenerateEd25519();
        var trusted = new byte[][] { pub };
        var manifest = ValidManifest();
        manifest.TryGetProperty("retentionSealReceiptId", out var sealId);
        var seal = SignSeal(manifest, priv, pub, kid, sealId.GetString()!);
        var canon = CanonicalBytes(manifest);
        var tampered = new byte[canon.Length + 1];
        Array.Copy(canon, tampered, canon.Length);
        tampered[canon.Length] = (byte)' ';
        var (code, err) = EvidencePack.VerifyRetentionSeal(manifest, seal, tampered, trusted);
        Assert.Equal(10, code);
        Assert.NotNull(err);
    }

    private static JsonElement ValidManifest()
    {
        var json = """
        {
          "schemaVersion": "1.0",
          "system": {
            "systemId": "sys-credit-01",
            "version": "1.0.0",
            "name": "Credit Scorer",
            "role": "provider",
            "riskTier": "high_risk_annex_iii",
            "retentionClass": "ten_years",
            "blockedDeploy": false
          },
          "retention": {
            "systemId": "sys-credit-01",
            "retentionClass": "ten_years",
            "minRetainUntilUnix": 2100000000,
            "updatedAtUnix": 1766680000
          },
          "envelopes": [
            { "receiptId": "r-env-1", "payload": { "envelopeId": "env-1", "systemId": "sys-credit-01" } }
          ],
          "testReports": [],
          "complianceArticles": [ "EP-INVENTORY" ],
          "retentionSealReceiptId": "r-seal-1",
          "exportedAtUnix": 1766680000
        }
        """;
        return JsonDocument.Parse(json).RootElement;
    }

    private static byte[] CanonicalBytes(JsonElement manifest)
    {
        // Re-serialize deterministically: the seal signs exact bytes; in tests we round-trip.
        return Encoding.UTF8.GetBytes(manifest.GetRawText());
    }

    private static (AsymmetricKeyParameter priv, byte[] pub, string kid) GenerateEd25519()
    {
        var gen = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
        gen.Init(new Org.BouncyCastle.Crypto.KeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), 256));
        var pair = gen.GenerateKeyPair();
        var pub = (Ed25519PublicKeyParameters)pair.Public;
        var priv = (Ed25519PrivateKeyParameters)pair.Private;
        var pubBytes = pub.GetEncoded();
        var kid = BitConverter.ToString(System.Security.Cryptography.SHA256.HashData(pubBytes)[..8]).Replace("-", "").ToLowerInvariant();
        return (priv, pubBytes, kid);
    }

    private static JsonElement SignSeal(JsonElement manifest, AsymmetricKeyParameter priv, byte[] pub, string kid, string receiptId)
    {
        var canon = CanonicalBytes(manifest);
        var msg = new byte[] { 0x6e, 0x65, 0x78, 0x75, 0x73, 0x2d, 0x61, 0x63, 0x70, 0x2f, 0x72, 0x65, 0x63, 0x65, 0x69, 0x70, 0x74, 0x2f, 0x76, 0x31, 0x2e, 0x32, 0x00 }.Concat(canon).ToArray();
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(msg, 0, msg.Length);
        var sig = signer.GenerateSignature();
        var seal = new {
            receiptId,
            alg = "Ed25519",
            kid,
            payloadSha256 = BitConverter.ToString(System.Security.Cryptography.SHA256.HashData(canon)).Replace("-", "").ToLowerInvariant(),
            publicKeyHex = BitConverter.ToString(pub).Replace("-", "").ToLowerInvariant(),
            signatureHex = BitConverter.ToString(sig).Replace("-", "").ToLowerInvariant()
        };
        return JsonSerializer.SerializeToElement(seal);
    }
}
