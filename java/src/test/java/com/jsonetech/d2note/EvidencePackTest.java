// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import static org.junit.jupiter.api.Assertions.*;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

final class EvidencePackTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void acceptsWrappedManifestAndReportsDriftWarning() throws Exception {
        byte[] raw = """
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
            """.getBytes(StandardCharsets.UTF_8);
        EvidencePack.Verdict v = EvidencePack.verify(EvidencePack.parse(raw));
        assertTrue(v.ok());
        assertEquals(1, v.outOfEnvelopeCount());
        assertEquals(1, v.warnings().size());
    }

    @Test
    void rejectsProfilingExemptionAndShortRetention() throws Exception {
        byte[] raw = """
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
                "assessment6_3": {"performsProfiling": true, "exemption": "narrow_procedural_task6_3a"}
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
            """.getBytes(StandardCharsets.UTF_8);
        EvidencePack.Verdict v = EvidencePack.verify(EvidencePack.parse(raw));
        assertFalse(v.ok());
        assertTrue(v.errors().size() >= 4);
    }

    @Test
    void strictRequiresTrustKeysExit18() throws Exception {
        JsonNode manifest = validManifest();
        byte[] canon = canonicalBytes(manifest);
        EvidencePack.SealResult res = EvidencePack.verifyRetentionSeal0(manifest, null, canon, new byte[0][]);
        assertEquals(18, res.code());
    }

    @Test
    void strictValidSealOk() throws Exception {
        Object[] keys = generateEd25519();
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) keys[0];
        byte[] pub = (byte[]) keys[1];
        String kid = (String) keys[2];
        byte[][] trusted = new byte[][] { pub };

        JsonNode manifest = validManifest();
        byte[] canon = canonicalBytes(manifest);
        JsonNode seal = signSeal(manifest, priv, pub, kid, "r-seal-1");

        EvidencePack.SealResult res = EvidencePack.verifyRetentionSeal0(manifest, seal, canon, trusted);
        assertEquals(0, res.code());

        EvidencePack.Verdict v = EvidencePack.verifyEvidencePackStrict(manifest, seal, canon, trusted, false);
        assertTrue(v.ok());
        assertEquals("OK", v.status());
        assertEquals(0, v.exitCode());
    }

    @Test
    void strictAllowUnverifiedUnverified() throws Exception {
        Object[] keys = generateEd25519();
        byte[] pub = (byte[]) keys[1];
        String kid = (String) keys[2];
        byte[][] trusted = new byte[][] { pub };

        JsonNode manifest = validManifest();
        byte[] canon = canonicalBytes(manifest);
        EvidencePack.Verdict v = EvidencePack.verifyEvidencePackStrict(manifest, null, canon, trusted, true);
        assertFalse(v.ok());
        assertEquals("UNVERIFIED", v.status());
        assertEquals(18, v.exitCode());
    }

    @Test
    void strictTamperedManifestExit10() throws Exception {
        Object[] keys = generateEd25519();
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) keys[0];
        byte[] pub = (byte[]) keys[1];
        String kid = (String) keys[2];
        byte[][] trusted = new byte[][] { pub };

        JsonNode manifest = validManifest();
        byte[] canon = canonicalBytes(manifest);
        JsonNode seal = signSeal(manifest, priv, pub, kid, "r-seal-1");
        byte[] tampered = new byte[canon.length + 1];
        System.arraycopy(canon, 0, tampered, 0, canon.length);
        tampered[canon.length] = (byte) ' ';

        EvidencePack.SealResult res = EvidencePack.verifyRetentionSeal0(manifest, seal, tampered, trusted);
        assertEquals(10, res.code());
    }

    // ----- helpers -----

    static final byte[] RECEIPT_V12_DOMAIN = "nexus-acp/receipt/v1.2\0".getBytes(StandardCharsets.US_ASCII);

    static JsonNode validManifest() throws Exception {
        String json = """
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
        return EvidencePack.parseDocument(json.getBytes(StandardCharsets.UTF_8)).manifest();
    }

    static byte[] canonicalBytes(JsonNode manifest) throws Exception {
        return MAPPER.writeValueAsBytes(manifest);
    }

    static Object[] generateEd25519() throws Exception {
        Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator();
        gen.init(new KeyGenerationParameters(new java.security.SecureRandom(), 256));
        org.bouncycastle.crypto.AsymmetricCipherKeyPair pair = gen.generateKeyPair();
        Ed25519PrivateKeyParameters priv = (Ed25519PrivateKeyParameters) pair.getPrivate();
        Ed25519PublicKeyParameters pub = (Ed25519PublicKeyParameters) pair.getPublic();
        byte[] pubBytes = pub.getEncoded();
        String kid = bytesToHex(java.util.Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(pubBytes), 8));
        return new Object[] { priv, pubBytes, kid };
    }

    static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    static JsonNode signSeal(JsonNode manifest, Ed25519PrivateKeyParameters priv, byte[] pub, String kid, String receiptId) throws Exception {
        byte[] canon = canonicalBytes(manifest);
        byte[] msg = new byte[RECEIPT_V12_DOMAIN.length + canon.length];
        System.arraycopy(RECEIPT_V12_DOMAIN, 0, msg, 0, RECEIPT_V12_DOMAIN.length);
        System.arraycopy(canon, 0, msg, RECEIPT_V12_DOMAIN.length, canon.length);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, priv);
        signer.update(msg, 0, msg.length);
        byte[] sig = signer.generateSignature();
        ObjectNode seal = MAPPER.createObjectNode();
        seal.put("receiptId", receiptId);
        seal.put("alg", "Ed25519");
        seal.put("kid", kid);
        seal.put("payloadSha256", bytesToHex(MessageDigest.getInstance("SHA-256").digest(canon)));
        seal.put("publicKeyHex", bytesToHex(pub));
        seal.put("signatureHex", bytesToHex(sig));
        return seal;
    }
}
