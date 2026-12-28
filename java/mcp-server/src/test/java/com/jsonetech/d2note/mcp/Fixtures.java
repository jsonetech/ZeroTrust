// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.jsonetech.d2note.Bundle;
import com.jsonetech.d2note.Crypto;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * Deterministic-key fixtures mirroring the TypeScript and Python MCP server
 * tests: witness key pairs are derived from SHA-256 of fixed labels, and all
 * cosignatures / retention seals are real Ed25519 signatures.
 */
final class Fixtures {
    static final ObjectMapper MAPPER = new ObjectMapper();

    static final String VALID_ROOT = "0123456789abcdef".repeat(4);
    static final String ROOT_B64 = Base64.getEncoder().encodeToString(Crypto.decodeHex(VALID_ROOT));
    static final String ORIGIN = "zt-checkpoint-log/v1";

    static final byte[] PRIV_W1 = Crypto.sha256("test-witness-w1".getBytes(StandardCharsets.UTF_8));
    static final byte[] PRIV_W2 = Crypto.sha256("test-witness-w2".getBytes(StandardCharsets.UTF_8));
    static final byte[] PUB_W1 = pubBytes(PRIV_W1);
    static final byte[] PUB_W2 = pubBytes(PRIV_W2);
    static final String PUB_W1_HEX = Crypto.bytesToHex(PUB_W1);
    static final String PUB_W2_HEX = Crypto.bytesToHex(PUB_W2);

    private Fixtures() {}

    static byte[] pubBytes(byte[] priv) {
        return new Ed25519PrivateKeyParameters(priv, 0).generatePublicKey().getEncoded();
    }

    static byte[] signEd(byte[] priv, byte[] msg) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, new Ed25519PrivateKeyParameters(priv, 0));
        signer.update(msg, 0, msg.length);
        return signer.generateSignature();
    }

    static byte[] canonicalText(String origin) {
        return (origin + "\n3\n" + ROOT_B64 + "\n").getBytes(StandardCharsets.UTF_8);
    }

    /** Real Ed25519 cosignature line: keyId[4] || ts[8] || sig[64] = 76 bytes. */
    static String cosigLine(String wid, byte[] priv, byte[] canonical, long ts) {
        byte[] payload = cosigPayload(wid, priv, canonical, ts, false);
        return Crypto.EM_DASH + " " + wid + " " + Base64.getEncoder().encodeToString(payload);
    }

    static byte[] cosigPayload(String wid, byte[] priv, byte[] canonical, long ts, boolean corruptSig) {
        byte[] pub = pubBytes(priv);
        byte[] keyId = Crypto.deriveKeyId(wid, Crypto.PAYLOAD_TYPE_ED25519, pub);
        byte[] msg = Crypto.buildCosignatureMessage(ts, canonical);
        byte[] sig = signEd(priv, msg);
        if (corruptSig) sig[0] ^= (byte) 0xFF;
        byte[] payload = new byte[4 + 8 + 64];
        System.arraycopy(keyId, 0, payload, 0, 4);
        for (int i = 0; i < 8; i++) {
            payload[4 + i] = (byte) ((ts >>> (56 - 8 * i)) & 0xFF);
        }
        System.arraycopy(sig, 0, payload, 12, 64);
        assert payload.length == 76;
        return payload;
    }

    /** D2 note with two real Ed25519 cosignatures. */
    static String validNote(String origin) {
        byte[] canon = canonicalText(origin);
        return origin + "\n3\n" + ROOT_B64 + "\n\n"
            + cosigLine("w1", PRIV_W1, canon, 1700000000L) + "\n"
            + cosigLine("w2", PRIV_W2, canon, 1700000000L) + "\n";
    }

    /** Parseable note with 76-byte all-zero cosignatures (never verifiable). */
    static String zeroSigNote(String origin) {
        String payload64 = Base64.getEncoder().encodeToString(new byte[76]);
        return origin + "\n3\n" + ROOT_B64 + "\n\n"
            + Crypto.EM_DASH + " w1 " + payload64 + "\n"
            + Crypto.EM_DASH + " w2 " + payload64 + "\n";
    }

    /**
     * Cosignatures with real key_ids and timestamps but corrupted signatures:
     * verification fails without a key_id mismatch (exercises the A3
     * fail-open guard instead of the crypto error).
     */
    static String tamperedSigNote(String origin) {
        byte[] canon = canonicalText(origin);
        return origin + "\n3\n" + ROOT_B64 + "\n\n"
            + Crypto.EM_DASH + " w1 "
            + Base64.getEncoder().encodeToString(cosigPayload("w1", PRIV_W1, canon, 1700000000L, true)) + "\n"
            + Crypto.EM_DASH + " w2 "
            + Base64.getEncoder().encodeToString(cosigPayload("w2", PRIV_W2, canon, 1700000000L, true)) + "\n";
    }

    static Path makeBundle(Path dir, String note) throws IOException {
        Files.createDirectories(dir);
        ObjectNode cp = MAPPER.createObjectNode();
        cp.put("root", VALID_ROOT);
        cp.put("tree_size", 3);
        cp.put("leaf_index", 0);
        Files.writeString(dir.resolve("checkpoint.json"), MAPPER.writeValueAsString(cp));
        Files.write(dir.resolve("root.bin"), Crypto.decodeHex(VALID_ROOT));
        Files.writeString(dir.resolve("checkpoint.note"), note);
        return dir;
    }

    static JsonNode validManifest() throws IOException {
        return MAPPER.readTree("""
            {
              "schemaVersion": "1.0",
              "system": {
                "systemId": "test-system",
                "version": "1.0",
                "name": "Test System",
                "role": "provider",
                "riskTier": "minimal",
                "retentionClass": "six_months"
              },
              "retention": {
                "systemId": "test-system",
                "retentionClass": "six_months",
                "minRetainUntilUnix": 2000000000
              },
              "retentionSealReceiptId": "seal-1",
              "complianceArticles": ["art.9"],
              "envelopes": [],
              "testReports": [],
              "exportedAtUnix": 1700000000
            }
            """);
    }

    /** Real Ed25519 retention seal over the canonical manifest bytes. */
    static ObjectNode sealFor(byte[] manifestCanon, byte[] priv) {
        byte[] pub = pubBytes(priv);
        String kid = Crypto.bytesToHex(Arrays.copyOf(Crypto.sha256(pub), 8));
        byte[] msg = new byte[Bundle.RECEIPT_V12_DOMAIN.length + manifestCanon.length];
        System.arraycopy(Bundle.RECEIPT_V12_DOMAIN, 0, msg, 0, Bundle.RECEIPT_V12_DOMAIN.length);
        System.arraycopy(manifestCanon, 0, msg, Bundle.RECEIPT_V12_DOMAIN.length, manifestCanon.length);
        byte[] sig = signEd(priv, msg);
        ObjectNode seal = MAPPER.createObjectNode();
        seal.put("receiptId", "seal-1");
        seal.put("alg", "Ed25519");
        seal.put("kid", kid);
        seal.put("payloadSha256", Crypto.bytesToHex(Crypto.sha256(manifestCanon)));
        seal.put("publicKeyHex", Crypto.bytesToHex(pub));
        seal.put("signatureHex", Crypto.bytesToHex(sig));
        return seal;
    }

    /** Write an evidence pack directory; returns the canonical manifest bytes. */
    static byte[] makePack(Path packDir, JsonNode manifest, ObjectNode seal) throws IOException {
        Files.createDirectories(packDir);
        byte[] canon = MAPPER.writeValueAsBytes(manifest);
        Files.write(packDir.resolve("manifest.json"), canon);
        if (seal != null) {
            Files.writeString(packDir.resolve("retentionSeal.json"), MAPPER.writeValueAsString(seal));
        }
        return canon;
    }

    static Path writeKeysDir(Path dir, Map<String, String> keys) throws IOException {
        Files.createDirectories(dir);
        for (Map.Entry<String, String> e : keys.entrySet()) {
            Files.writeString(dir.resolve(e.getKey() + ".hex"), e.getValue());
        }
        return dir;
    }

    /** Write (or overwrite) retentionSeal.json in a pack directory. */
    static Path writeObjectSeal(Path packDir, ObjectNode seal) throws IOException {
        Files.writeString(packDir.resolve("retentionSeal.json"), MAPPER.writeValueAsString(seal));
        return packDir;
    }

    static ObjectNode args(Object... kv) {
        ObjectNode node = MAPPER.createObjectNode();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            String key = (String) kv[i];
            Object v = kv[i + 1];
            if (v == null) {
                node.putNull(key);
            } else if (v instanceof Boolean b) {
                node.put(key, b);
            } else if (v instanceof Integer n) {
                node.put(key, n);
            } else {
                node.put(key, String.valueOf(v));
            }
        }
        return node;
    }
}
