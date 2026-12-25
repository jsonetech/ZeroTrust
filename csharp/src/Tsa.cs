using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Store;

namespace D2Note.Verify;

public static class Tsa
{
    private static readonly DerObjectIdentifier OidTimeStamping = new("1.3.6.1.5.5.7.3.8");
    private static readonly DerObjectIdentifier OidSha256 = new("2.16.840.1.101.3.4.2.1");
    private static readonly DerObjectIdentifier OidSha384 = new("2.16.840.1.101.3.4.2.2");
    private static readonly DerObjectIdentifier OidSha512 = new("2.16.840.1.101.3.4.2.3");

    private static byte[] HashDataForOid(string oid, byte[] data)
    {
        if (oid == OidSha256.Id) return SHA256.HashData(data);
        if (oid == OidSha384.Id) return SHA384.HashData(data);
        if (oid == OidSha512.Id) return SHA512.HashData(data);
        throw new FormatException($"unsupported TSA digest algorithm OID {oid}");
    }

    private static List<X509Certificate> ReadPemCerts(string path)
    {
        var parser = new X509CertificateParser();
        using var fs = File.OpenRead(path);
        var certs = parser.ReadCertificates(fs).OfType<X509Certificate>().ToList();
        if (certs.Count == 0)
            throw new FormatException("no PEM certificates found");
        return certs;
    }

    private static bool VerifyChainAt(
        X509Certificate signer,
        List<X509Certificate> intermediates,
        List<X509Certificate> roots,
        DateTime atTimeUtc,
        HashSet<string> seen)
    {
        if (atTimeUtc < signer.NotBefore.ToUniversalTime() || atTimeUtc > signer.NotAfter.ToUniversalTime())
            return false;
        var encoded = signer.GetEncoded();
        if (roots.Any(r => r.GetEncoded().AsSpan().SequenceEqual(encoded)))
            return true;
        var fp = Convert.ToHexStringLower(SHA256.HashData(encoded));
        if (!seen.Add(fp)) return false;

        foreach (var root in roots)
        {
            if (atTimeUtc < root.NotBefore.ToUniversalTime() || atTimeUtc > root.NotAfter.ToUniversalTime())
                continue;
            try
            {
                signer.Verify(root.GetPublicKey());
                return true;
            }
            catch { }
        }
        foreach (var inter in intermediates)
        {
            if (inter.GetEncoded().AsSpan().SequenceEqual(encoded)) continue;
            try
            {
                signer.Verify(inter.GetPublicKey());
                if (VerifyChainAt(inter, intermediates, roots, atTimeUtc, seen))
                    return true;
            }
            catch { }
        }
        return false;
    }

    public static (int ExitCode, string? Error) VerifyTokenDer(
        byte[] tokenDer,
        byte[] expectedData,
        List<X509Certificate> roots,
        List<X509Certificate> extras)
    {
        TimeStampResponse resp;
        try
        {
            resp = new TimeStampResponse(tokenDer);
        }
        catch (Exception ex)
        {
            return (Quorum.ExitFormat, $"TSA token is not valid DER TimeStampResp: {ex.Message}");
        }

        if (resp.Status != 0 && resp.Status != 1)
            return (Quorum.ExitCrypto, $"TSA refused request with PKI status {resp.Status}");

        var token = resp.TimeStampToken;
        if (token is null)
            return (Quorum.ExitFormat, "TSA response contains no timeStampToken");

        var info = token.TimeStampInfo;
        var imprintAlg = info.MessageImprintAlgOid;
        byte[] wantImprint;
        try
        {
            wantImprint = HashDataForOid(imprintAlg, expectedData);
        }
        catch (FormatException ex)
        {
            return (Quorum.ExitFormat, ex.Message);
        }
        if (!info.GetMessageImprintDigest().AsSpan().SequenceEqual(wantImprint))
            return (Quorum.ExitCrypto, "TSA token messageImprint does not match root.bin");

        var cms = token.ToCmsSignedData();
        var embedded = cms.GetCertificates().EnumerateMatches(null).ToList();
        var allInter = new List<X509Certificate>(embedded);
        allInter.AddRange(extras);
        var allCandidates = new List<X509Certificate>(allInter);
        allCandidates.AddRange(roots);

        var signerInfos = cms.GetSignerInfos().GetSigners().ToList();
        if (signerInfos.Count == 0)
            return (Quorum.ExitFormat, "TSA SignedData has no SignerInfo");
        var signerInfo = signerInfos[0];
        var sid = signerInfo.SignerID;
        var signer = allCandidates.FirstOrDefault(c => sid.Match(c));
        if (signer is null)
            return (Quorum.ExitCrypto, "TSA signer certificate not found in token");

        var ekuList = signer.GetExtendedKeyUsage();
        if (ekuList is null || !ekuList.Contains(OidTimeStamping))
            return (Quorum.ExitCrypto, "TSA signer certificate lacks id-kp-timeStamping EKU");

        var genTimeUtc = info.GenTime.ToUniversalTime();
        if (!VerifyChainAt(signer, allInter, roots, genTimeUtc, []))
            return (Quorum.ExitCrypto, "TSA certificate chain verification failed");

        try
        {
            if (!signerInfo.Verify(signer))
                return (Quorum.ExitCrypto, "TSA CMS signature invalid");
        }
        catch (Exception ex)
        {
            return (Quorum.ExitCrypto, $"TSA CMS signature invalid: {ex.Message}");
        }

        return (0, null);
    }

    public static (string Status, int ExitCode, string? Error) VerifyBundleTsaTokens(
        string bundleDir,
        byte[] expectedData)
    {
        var tokens = Directory.GetFiles(bundleDir, "token-*.tsr").OrderBy(p => p, StringComparer.Ordinal).ToList();
        if (tokens.Count == 0)
            return ("absent", 0, null);

        var rootsPath = Path.Combine(bundleDir, "roots.pem");
        if (!File.Exists(rootsPath))
            return ("present_unverified", 0, null);

        List<X509Certificate> roots;
        try
        {
            roots = ReadPemCerts(rootsPath);
        }
        catch (Exception ex)
        {
            return ("", Quorum.ExitFormat, $"roots.pem invalid: {ex.Message}");
        }

        var extras = new List<X509Certificate>();
        var signerPath = Path.Combine(bundleDir, "signer.pem");
        if (File.Exists(signerPath))
        {
            try
            {
                extras = ReadPemCerts(signerPath);
            }
            catch (Exception ex)
            {
                return ("", Quorum.ExitFormat, $"signer.pem invalid: {ex.Message}");
            }
        }

        foreach (var tokPath in tokens)
        {
            var (code, err) = VerifyTokenDer(File.ReadAllBytes(tokPath), expectedData, roots, extras);
            if (err is not null)
                return ("", code, $"{Path.GetFileName(tokPath)}: {err}");
        }
        return ("verified", 0, null);
    }
}
