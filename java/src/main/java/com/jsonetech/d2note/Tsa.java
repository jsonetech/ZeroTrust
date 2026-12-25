package com.jsonetech.d2note;

import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.*;
import java.util.stream.Stream;

public final class Tsa {
    private static final String OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
    private static final String OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
    private static final String OID_CONTENT_TYPE = "1.2.840.113549.1.9.3";
    private static final String OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
    private static final String OID_SHA256 = "2.16.840.1.101.3.4.2.1";
    private static final String OID_SHA384 = "2.16.840.1.101.3.4.2.2";
    private static final String OID_SHA512 = "2.16.840.1.101.3.4.2.3";
    private static final String OID_RSA_PSS = "1.2.840.113549.1.1.10";
    private static final String OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8";

    public record TsaOutcome(String status, int exitCode, String error) {}

    private Tsa() {}

    private static String jcaDigestName(String oid) {
        return switch (oid) {
            case OID_SHA256 -> "SHA-256";
            case OID_SHA384 -> "SHA-384";
            case OID_SHA512 -> "SHA-512";
            default -> throw new IllegalArgumentException("unsupported TSA digest algorithm OID " + oid);
        };
    }

    private static List<X509Certificate> readPemCerts(Path path) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        byte[] raw = Files.readAllBytes(path);
        var certs = cf.generateCertificates(new ByteArrayInputStream(raw));
        List<X509Certificate> out = new ArrayList<>();
        for (var c : certs) {
            if (c instanceof X509Certificate x) out.add(x);
        }
        if (out.isEmpty()) throw new IllegalArgumentException("no PEM certificates found");
        return out;
    }

    private static boolean verifyChainAt(
        X509Certificate signer,
        List<X509Certificate> intermediates,
        List<X509Certificate> roots,
        Date atTime,
        Set<String> seen
    ) {
        try {
            signer.checkValidity(atTime);
        } catch (Exception e) {
            return false;
        }
        byte[] encoded;
        try {
            encoded = signer.getEncoded();
        } catch (Exception e) {
            return false;
        }
        for (X509Certificate r : roots) {
            try {
                if (Arrays.equals(r.getEncoded(), encoded)) return true;
            } catch (Exception ignored) {}
        }
        String fp = HexFormat.of().formatHex(sha256(encoded));
        if (!seen.add(fp)) return false;

        for (X509Certificate r : roots) {
            try {
                r.checkValidity(atTime);
                signer.verify(r.getPublicKey());
                return true;
            } catch (Exception ignored) {}
        }
        for (X509Certificate ic : intermediates) {
            try {
                if (Arrays.equals(ic.getEncoded(), encoded)) continue;
                signer.verify(ic.getPublicKey());
                if (verifyChainAt(ic, intermediates, roots, atTime, seen)) return true;
            } catch (Exception ignored) {}
        }
        return false;
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] certSki(X509Certificate cert) {
        byte[] ext = cert.getExtensionValue("2.5.29.14");
        if (ext == null) return null;
        try {
            ASN1OctetString outer = ASN1OctetString.getInstance(ext);
            ASN1OctetString inner = ASN1OctetString.getInstance(outer.getOctets());
            return inner.getOctets();
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] certRawIssuer(X509Certificate cert) throws Exception {
        ASN1Sequence seq = ASN1Sequence.getInstance(cert.getEncoded());
        ASN1Sequence tbs = ASN1Sequence.getInstance(seq.getObjectAt(0));
        int idx = tbs.getObjectAt(0) instanceof ASN1TaggedObject ? 1 : 0;
        return tbs.getObjectAt(idx + 2).toASN1Primitive().getEncoded(ASN1Encoding.DER);
    }

    private static boolean verifyCmsSignature(
        X509Certificate signer,
        String digestOid,
        String sigAlgOid,
        byte[] signedAttrsSetDer,
        byte[] sigBytes
    ) throws Exception {
        PublicKey pub = signer.getPublicKey();
        String jcaHash = jcaDigestName(digestOid);
        String shortHash = jcaHash.replace("-", "");
        Signature verifier;
        if (pub instanceof RSAPublicKey) {
            if (OID_RSA_PSS.equals(sigAlgOid)) {
                verifier = Signature.getInstance("RSASSA-PSS");
                MGF1ParameterSpec mgf = switch (digestOid) {
                    case OID_SHA384 -> MGF1ParameterSpec.SHA384;
                    case OID_SHA512 -> MGF1ParameterSpec.SHA512;
                    default -> MGF1ParameterSpec.SHA256;
                };
                int saltLen = switch (digestOid) {
                    case OID_SHA384 -> 48;
                    case OID_SHA512 -> 64;
                    default -> 32;
                };
                verifier.setParameter(new PSSParameterSpec(jcaHash, "MGF1", mgf, saltLen, 1));
            } else {
                verifier = Signature.getInstance(shortHash + "withRSA");
            }
        } else if (pub instanceof ECPublicKey) {
            verifier = Signature.getInstance(shortHash + "withECDSA");
        } else {
            return false;
        }
        verifier.initVerify(pub);
        verifier.update(signedAttrsSetDer);
        return verifier.verify(sigBytes);
    }

    public static TsaOutcome verifyTokenDer(
        byte[] tokenDer,
        byte[] expectedData,
        List<X509Certificate> roots,
        List<X509Certificate> extras
    ) {
        try {
            ASN1Sequence top = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(tokenDer));
            if (!Arrays.equals(top.getEncoded(ASN1Encoding.DER), tokenDer)) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA token has trailing bytes");
            }
            ASN1Sequence statusInfo = ASN1Sequence.getInstance(top.getObjectAt(0));
            int status = ASN1Integer.getInstance(statusInfo.getObjectAt(0)).intValueExact();
            if (status != 0 && status != 1) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA refused request with PKI status " + status);
            }
            if (top.size() < 2) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA response contains no timeStampToken");
            }

            ASN1Sequence ci = ASN1Sequence.getInstance(top.getObjectAt(1));
            String ctOid = ASN1ObjectIdentifier.getInstance(ci.getObjectAt(0)).getId();
            if (!OID_SIGNED_DATA.equals(ctOid)) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA token contentType is not id-signedData");
            }
            ASN1Sequence sd = ASN1Sequence.getInstance(
                ASN1TaggedObject.getInstance(ci.getObjectAt(1)).getBaseObject()
            );
            ASN1Sequence eci = ASN1Sequence.getInstance(sd.getObjectAt(2));
            String eciOid = ASN1ObjectIdentifier.getInstance(eci.getObjectAt(0)).getId();
            if (!OID_TST_INFO.equals(eciOid)) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA eContentType is not id-ct-TSTInfo");
            }
            ASN1OctetString tstOctets = ASN1OctetString.getInstance(
                ASN1TaggedObject.getInstance(eci.getObjectAt(1)).getBaseObject()
            );
            byte[] tstDer = tstOctets.getOctets();
            ASN1Sequence tst = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(tstDer));
            if (ASN1Integer.getInstance(tst.getObjectAt(0)).intValueExact() != 1) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "unsupported TSTInfo version");
            }
            ASN1Sequence imprint = ASN1Sequence.getInstance(tst.getObjectAt(2));
            String impAlgOid = AlgorithmIdentifier.getInstance(imprint.getObjectAt(0)).getAlgorithm().getId();
            byte[] gotImprint = ASN1OctetString.getInstance(imprint.getObjectAt(1)).getOctets();
            byte[] wantImprint = MessageDigest.getInstance(jcaDigestName(impAlgOid)).digest(expectedData);
            if (!Arrays.equals(gotImprint, wantImprint)) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA token messageImprint does not match root.bin");
            }
            Date genTime = ASN1GeneralizedTime.getInstance(tst.getObjectAt(4)).getDate();

            int idx = 3;
            List<X509Certificate> embedded = new ArrayList<>();
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            if (idx < sd.size() && sd.getObjectAt(idx) instanceof ASN1TaggedObject t && t.getTagNo() == 0) {
                ASN1Set certSet = ASN1Set.getInstance(t, false);
                for (ASN1Encodable e : certSet) {
                    if (e.toASN1Primitive() instanceof ASN1Sequence certSeq) {
                        byte[] der = certSeq.getEncoded(ASN1Encoding.DER);
                        embedded.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
                    }
                }
                idx++;
            }
            if (idx < sd.size() && sd.getObjectAt(idx) instanceof ASN1TaggedObject t && t.getTagNo() == 1) {
                idx++;
            }
            ASN1Set signerInfos = ASN1Set.getInstance(sd.getObjectAt(idx));
            if (signerInfos.size() == 0) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA SignedData has no SignerInfo");
            }
            ASN1Sequence si = ASN1Sequence.getInstance(signerInfos.getObjectAt(0));
            ASN1Encodable sid = si.getObjectAt(1);
            String digestOid = AlgorithmIdentifier.getInstance(si.getObjectAt(2)).getAlgorithm().getId();

            List<X509Certificate> candidates = new ArrayList<>(embedded);
            candidates.addAll(extras);
            candidates.addAll(roots);

            X509Certificate signer = null;
            if (sid instanceof ASN1TaggedObject t && t.getTagNo() == 0) {
                byte[] wantSki = ASN1OctetString.getInstance(t, false).getOctets();
                for (X509Certificate c : candidates) {
                    byte[] ski = certSki(c);
                    if (ski != null && Arrays.equals(ski, wantSki)) {
                        signer = c;
                        break;
                    }
                }
            } else {
                ASN1Sequence ias = ASN1Sequence.getInstance(sid);
                byte[] wantIssuer = ias.getObjectAt(0).toASN1Primitive().getEncoded(ASN1Encoding.DER);
                BigInteger wantSerial = ASN1Integer.getInstance(ias.getObjectAt(1)).getValue();
                for (X509Certificate c : candidates) {
                    if (Arrays.equals(certRawIssuer(c), wantIssuer) && c.getSerialNumber().equals(wantSerial)) {
                        signer = c;
                        break;
                    }
                }
            }
            if (signer == null) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA signer certificate not found in token");
            }
            List<String> eku = signer.getExtendedKeyUsage();
            if (eku == null || !eku.contains(OID_EKU_TIMESTAMPING)) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA signer certificate lacks id-kp-timeStamping EKU");
            }

            List<X509Certificate> allInter = new ArrayList<>(embedded);
            allInter.addAll(extras);
            if (!verifyChainAt(signer, allInter, roots, genTime, new HashSet<>())) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA certificate chain verification failed");
            }

            int sIdx = 3;
            if (sIdx >= si.size() || !(si.getObjectAt(sIdx) instanceof ASN1TaggedObject saTag) || saTag.getTagNo() != 0) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA SignerInfo missing signedAttrs");
            }
            ASN1Set signedAttrs = ASN1Set.getInstance(saTag, false);
            sIdx++;
            String sigAlgOid = AlgorithmIdentifier.getInstance(si.getObjectAt(sIdx++)).getAlgorithm().getId();
            byte[] sigBytes = ASN1OctetString.getInstance(si.getObjectAt(sIdx)).getOctets();

            String gotCt = "";
            byte[] gotMd = null;
            for (ASN1Encodable ae : signedAttrs) {
                ASN1Sequence attr = ASN1Sequence.getInstance(ae);
                String aOid = ASN1ObjectIdentifier.getInstance(attr.getObjectAt(0)).getId();
                ASN1Set vals = ASN1Set.getInstance(attr.getObjectAt(1));
                if (OID_CONTENT_TYPE.equals(aOid) && vals.size() > 0) {
                    gotCt = ASN1ObjectIdentifier.getInstance(vals.getObjectAt(0)).getId();
                } else if (OID_MESSAGE_DIGEST.equals(aOid) && vals.size() > 0) {
                    gotMd = ASN1OctetString.getInstance(vals.getObjectAt(0)).getOctets();
                }
            }
            if (!OID_TST_INFO.equals(gotCt)) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA signedAttrs contentType is not id-ct-TSTInfo");
            }
            byte[] wantMd = MessageDigest.getInstance(jcaDigestName(digestOid)).digest(tstDer);
            if (!Arrays.equals(gotMd, wantMd)) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA signedAttrs messageDigest does not match TSTInfo");
            }

            byte[] signedAttrsSetDer = signedAttrs.getEncoded(ASN1Encoding.DER);
            if (!verifyCmsSignature(signer, digestOid, sigAlgOid, signedAttrsSetDer, sigBytes)) {
                return new TsaOutcome("", Quorum.EXIT_CRYPTO, "TSA CMS signature invalid");
            }
            return new TsaOutcome("verified", 0, null);
        } catch (IllegalArgumentException e) {
            return new TsaOutcome("", Quorum.EXIT_FORMAT, e.getMessage());
        } catch (Exception e) {
            return new TsaOutcome("", Quorum.EXIT_FORMAT, "TSA token invalid: " + e.getMessage());
        }
    }

    public static TsaOutcome verifyBundleTsaTokens(Path bdir, byte[] expectedData) {
        List<Path> tokens = new ArrayList<>();
        try (Stream<Path> list = Files.list(bdir)) {
            list.filter(p -> {
                String n = p.getFileName().toString();
                return n.startsWith("token-") && n.endsWith(".tsr");
            }).sorted().forEach(tokens::add);
        } catch (IOException e) {
            return new TsaOutcome("", Quorum.EXIT_READ, e.getMessage());
        }
        if (tokens.isEmpty()) return new TsaOutcome("absent", 0, null);

        Path rootsPath = bdir.resolve("roots.pem");
        if (!Files.isRegularFile(rootsPath)) return new TsaOutcome("present_unverified", 0, null);

        List<X509Certificate> roots;
        try {
            roots = readPemCerts(rootsPath);
        } catch (Exception e) {
            return new TsaOutcome("", Quorum.EXIT_FORMAT, "roots.pem invalid: " + e.getMessage());
        }
        List<X509Certificate> extras = new ArrayList<>();
        Path signerPath = bdir.resolve("signer.pem");
        if (Files.isRegularFile(signerPath)) {
            try {
                extras = readPemCerts(signerPath);
            } catch (Exception e) {
                return new TsaOutcome("", Quorum.EXIT_FORMAT, "signer.pem invalid: " + e.getMessage());
            }
        }
        for (Path tok : tokens) {
            try {
                TsaOutcome res = verifyTokenDer(Files.readAllBytes(tok), expectedData, roots, extras);
                if (res.error() != null) {
                    return new TsaOutcome("", res.exitCode(), tok.getFileName() + ": " + res.error());
                }
            } catch (IOException e) {
                return new TsaOutcome("", Quorum.EXIT_READ, tok.getFileName() + ": " + e.getMessage());
            }
        }
        return new TsaOutcome("verified", 0, null);
    }
}
