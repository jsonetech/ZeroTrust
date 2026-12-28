package com.jsonetech.d2note;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

public final class Crypto {
    public static final char EM_DASH = '\u2014';
    public static final int ED25519_PUBKEY_SIZE = 32;
    public static final int ED25519_SIG_SIZE = 64;
    public static final int ED25519_COSIG_PAYLOAD_SIZE = 4 + 8 + ED25519_SIG_SIZE; // 76
    public static final int LOG_SIG_PAYLOAD_SIZE = 68;
    public static final int MLDSA44_PUBKEY_SIZE = 1312;
    public static final int MLDSA44_SIG_SIZE = 2420;
    public static final int MLDSA44_PAYLOAD_SIZE = 4 + 8 + MLDSA44_SIG_SIZE; // 2432
    public static final String COSIGNATURE_DOMAIN = "cosignature/v1";

    public static final byte PAYLOAD_TYPE_LOG = 0x01;
    public static final byte PAYLOAD_TYPE_ED25519 = 0x04;
    public static final byte PAYLOAD_TYPE_MLDSA44 = 0x06;

    private static final Pattern B64_RE = Pattern.compile("^[A-Za-z0-9+/]+={0,2}$");
    private static final Pattern HEX_RE = Pattern.compile("^[0-9a-fA-F]*$");
    private static final HexFormat HEX = HexFormat.of();

    private Crypto() {}

    public static byte[] sha256(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] deriveKeyId(String name, byte typ, byte[] publicKey) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(name.getBytes(StandardCharsets.UTF_8));
            sha.update((byte) 0x0A);
            sha.update(typ);
            sha.update(publicKey);
            return Arrays.copyOf(sha.digest(), 4);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static boolean keyIdEqual(byte[] got, byte[] expected) {
        return got.length == 4 && expected.length == 4 && MessageDigest.isEqual(got, expected);
    }

    public static boolean isZeroKey(byte[] pub) {
        byte acc = 0;
        for (byte b : pub) acc |= b;
        return acc == 0;
    }

    public static byte[] buildCosignatureMessage(long timestamp, byte[] canonicalText) {
        byte[] prefix = (COSIGNATURE_DOMAIN + "\ntime " + Long.toUnsignedString(timestamp) + "\n").getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[prefix.length + canonicalText.length];
        System.arraycopy(prefix, 0, out, 0, prefix.length);
        System.arraycopy(canonicalText, 0, out, prefix.length, canonicalText.length);
        return out;
    }

    public static long readUint64BE(byte[] bytes, int offset) {
        long val = 0;
        for (int i = 0; i < 8; i++) {
            val = (val << 8) | (bytes[offset + i] & 0xFFL);
        }
        return val;
    }

    public static byte[] decodeBase64Strict(String b64) {
        if (b64 == null || b64.isEmpty()) {
            throw new IllegalArgumentException("invalid base64: empty");
        }
        for (int i = 0; i < b64.length(); i++) {
            if (Character.isWhitespace(b64.charAt(i))) {
                throw new IllegalArgumentException("invalid base64: contains whitespace");
            }
        }
        if (b64.length() % 4 != 0 || !B64_RE.matcher(b64).matches()) {
            throw new IllegalArgumentException("invalid base64: bad characters or padding");
        }
        byte[] raw = Base64.getDecoder().decode(b64);
        if (!Base64.getEncoder().encodeToString(raw).equals(b64)) {
            throw new IllegalArgumentException("invalid base64: non-canonical padding");
        }
        return raw;
    }

    public static byte[] decodeHex(String hexStr) {
        if (hexStr == null || hexStr.length() % 2 != 0 || !HEX_RE.matcher(hexStr).matches()) {
            throw new IllegalArgumentException("invalid hex string");
        }
        return HEX.parseHex(hexStr);
    }

    public static String bytesToHex(byte[] bytes) {
        return HEX.formatHex(bytes);
    }

    public static byte[] decodePublicKey32(String val) {
        try {
            byte[] b = decodeHex(val);
            if (b.length == ED25519_PUBKEY_SIZE) return b;
        } catch (IllegalArgumentException ignored) {}
        try {
            byte[] b = decodeBase64Strict(val);
            if (b.length == ED25519_PUBKEY_SIZE) return b;
        } catch (IllegalArgumentException ignored) {}
        throw new IllegalArgumentException("public key must be 32 bytes in hex or base64 C2SP");
    }

    public static byte[] decodeWitnessPublicKey(String val) {
        try {
            byte[] b = decodeHex(val);
            if (b.length == ED25519_PUBKEY_SIZE || b.length == MLDSA44_PUBKEY_SIZE) return b;
        } catch (IllegalArgumentException ignored) {}
        try {
            byte[] b = decodeBase64Strict(val);
            if (b.length == ED25519_PUBKEY_SIZE || b.length == MLDSA44_PUBKEY_SIZE) return b;
        } catch (IllegalArgumentException ignored) {}
        throw new IllegalArgumentException(
            "witness public key must be Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes) in hex or base64"
        );
    }

    public static byte classifyPayload(byte[] payload) {
        return switch (payload.length) {
            case LOG_SIG_PAYLOAD_SIZE -> PAYLOAD_TYPE_LOG;
            case ED25519_COSIG_PAYLOAD_SIZE -> PAYLOAD_TYPE_ED25519;
            case MLDSA44_PAYLOAD_SIZE -> PAYLOAD_TYPE_MLDSA44;
            default -> throw new IllegalArgumentException("payload length not supported: " + payload.length);
        };
    }

    public static void validateWitnessId(String wid) {
        if (wid == null || wid.isEmpty()) {
            throw new IllegalArgumentException("witness_id empty");
        }
        for (int i = 0; i < wid.length(); i++) {
            char c = wid.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                throw new IllegalArgumentException("witness_id contains whitespace");
            }
        }
    }

    public static boolean verifyEd25519(String witnessId, byte[] signature, byte[] message, byte[] publicKey) {
        if (publicKey.length != ED25519_PUBKEY_SIZE) {
            throw new IllegalArgumentException("key for " + witnessId + " is not 32 bytes");
        }
        if (signature.length != ED25519_SIG_SIZE) {
            return false;
        }
        try {
            Ed25519PublicKeyParameters pk = new Ed25519PublicKeyParameters(publicKey, 0);
            Ed25519Signer signer = new Ed25519Signer();
            signer.init(false, pk);
            signer.update(message, 0, message.length);
            return signer.verifySignature(signature);
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean verifyMlDsa44(String witnessId, byte[] signature, byte[] message, byte[] publicKey) {
        if (signature.length != MLDSA44_SIG_SIZE) {
            throw new IllegalArgumentException(
                "ML-DSA-44 signature for " + witnessId + " is not " + MLDSA44_SIG_SIZE + " bytes"
            );
        }
        if (publicKey.length != MLDSA44_PUBKEY_SIZE) {
            return false;
        }
        try {
            MLDSAPublicKeyParameters pk = new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44, publicKey);
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, pk);
            signer.update(message, 0, message.length);
            return signer.verifySignature(signature);
        } catch (Exception e) {
            return false;
        }
    }
}
