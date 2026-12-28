package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

public final class Bundle {
    public static final byte[] RECEIPT_V12_DOMAIN = "nexus-acp/receipt/v1.2\0".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern LOWER_HEX_RE = Pattern.compile("^[0-9a-f]+$");
    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public record ReceiptEnvelope(String alg, String kid, String payloadSha256, String publicKeyHex, String signatureHex) {}
    public record BundleVerification(boolean merkleVerified, boolean receiptVerified, String tsaStatus) {}
    public record BundleCheckOutcome(BundleVerification result, int exitCode, String error) {}

    private Bundle() {}

    private static byte[] sha256(byte[] prefix, byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(prefix);
            for (byte[] p : parts) md.update(p);
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] merkleLeafHash(byte[] leaf) {
        return sha256(new byte[]{0x00}, leaf);
    }

    public static byte[] merkleNodeHash(byte[] left, byte[] right) {
        return sha256(new byte[]{0x01}, left, right);
    }

    public static boolean verifyInclusionRfc9162(byte[] leaf, BigInteger leafIndex, BigInteger treeSize, List<byte[]> proof, byte[] expectedRoot) {
        if (treeSize.signum() <= 0 || leafIndex.signum() < 0 || leafIndex.compareTo(treeSize) >= 0 || expectedRoot.length != 32) {
            return false;
        }
        BigInteger fn = leafIndex;
        BigInteger sn = treeSize.subtract(BigInteger.ONE);
        byte[] r = merkleLeafHash(leaf);
        for (byte[] p : proof) {
            if (sn.signum() == 0) return false;
            if (fn.testBit(0) || fn.equals(sn)) {
                r = merkleNodeHash(p, r);
                while (fn.signum() != 0 && !fn.testBit(0)) {
                    fn = fn.shiftRight(1);
                    sn = sn.shiftRight(1);
                }
            } else {
                r = merkleNodeHash(r, p);
            }
            fn = fn.shiftRight(1);
            sn = sn.shiftRight(1);
        }
        return sn.signum() == 0 && Arrays.equals(r, expectedRoot);
    }

    public static List<byte[]> parseInclusionProof(String raw) {
        List<byte[]> proof = new ArrayList<>();
        for (String line : raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) continue;
            if (trimmed.length() != 64 || !LOWER_HEX_RE.matcher(trimmed).matches()) {
                throw new IllegalArgumentException("inclusion-proof.txt contains non-64-char lowercase hex sibling");
            }
            proof.add(HEX.parseHex(trimmed));
        }
        return proof;
    }

    public static byte[] rebuildSignedReceiptLeaf(ReceiptEnvelope env, byte[] receiptCanonical) {
        byte[] prefix = ("{\"alg\":\"" + env.alg + "\",\"kid\":\"" + env.kid
            + "\",\"payloadSha256\":\"" + env.payloadSha256
            + "\",\"publicKeyHex\":\"" + env.publicKeyHex + "\",\"receipt\":").getBytes(StandardCharsets.UTF_8);
        byte[] suffix = (",\"signatureHex\":\"" + env.signatureHex + "\"}").getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream bos = new ByteArrayOutputStream(prefix.length + receiptCanonical.length + suffix.length);
        bos.writeBytes(prefix);
        bos.writeBytes(receiptCanonical);
        bos.writeBytes(suffix);
        return bos.toByteArray();
    }

    public static ReceiptEnvelope verifyReceiptEnvelope(String envRaw, byte[] receiptCanonical, byte[][] trustedKeys) {
        JsonNode node;
        try {
            node = MAPPER.readTree(envRaw);
        } catch (Exception e) {
            throw new IllegalArgumentException("receipt.envelope.json invalid JSON: " + e.getMessage());
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("receipt.envelope.json invalid JSON: expected object");
        }
        String alg = textField(node, "alg");
        String kid = textField(node, "kid");
        String payloadSha256 = textField(node, "payloadSha256");
        String pubHex = textField(node, "publicKeyHex");
        String sigHex = textField(node, "signatureHex");

        if (!"Ed25519".equals(alg)) throw new IllegalArgumentException("receipt.envelope.json alg must be Ed25519, got \"" + alg + "\"");
        if (kid.length() != 16 || !LOWER_HEX_RE.matcher(kid).matches()) throw new IllegalArgumentException("receipt.envelope.json kid must be 16 lowercase hex characters");
        if (payloadSha256.length() != 64 || !LOWER_HEX_RE.matcher(payloadSha256).matches()) throw new IllegalArgumentException("receipt.envelope.json payloadSha256 must be 64 lowercase hex characters");
        if (pubHex.length() != 64 || !LOWER_HEX_RE.matcher(pubHex).matches()) throw new IllegalArgumentException("receipt.envelope.json publicKeyHex must be 64 lowercase hex characters");
        if (sigHex.length() != 128 || !LOWER_HEX_RE.matcher(sigHex).matches()) throw new IllegalArgumentException("receipt.envelope.json signatureHex must be 128 lowercase hex characters");

        String actualHash = HEX.formatHex(sha256(receiptCanonical));
        if (!actualHash.equals(payloadSha256)) {
            throw new IllegalStateException("receipt.canonical.json hash " + actualHash + " differs from envelope payloadSha256 " + payloadSha256);
        }
        byte[] pubKey = HEX.parseHex(pubHex);
        if (pubKey.length != 32 || Crypto.isZeroKey(pubKey)) {
            throw new IllegalStateException("receipt.envelope.json publicKeyHex is invalid or all-zero");
        }
        if (trustedKeys == null || trustedKeys.length == 0) {
            throw new IllegalStateException("receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)");
        }
        boolean trusted = false;
        for (byte[] tk : trustedKeys) {
            if (Arrays.equals(tk, pubKey)) { trusted = true; break; }
        }
        if (!trusted) {
            throw new IllegalStateException("receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys");
        }
        String expectedKid = HEX.formatHex(Arrays.copyOf(sha256(pubKey), 8));
        if (!expectedKid.equals(kid)) {
            throw new IllegalStateException("receipt.envelope.json kid " + kid + " differs from SHA-256(publicKey)[:8] " + expectedKid);
        }
        byte[] sig = HEX.parseHex(sigHex);
        byte[] msg = new byte[RECEIPT_V12_DOMAIN.length + receiptCanonical.length];
        System.arraycopy(RECEIPT_V12_DOMAIN, 0, msg, 0, RECEIPT_V12_DOMAIN.length);
        System.arraycopy(receiptCanonical, 0, msg, RECEIPT_V12_DOMAIN.length, receiptCanonical.length);
        if (!Crypto.verifyEd25519("receipt:" + kid, sig, msg, pubKey)) {
            throw new IllegalStateException("receipt Ed25519 signature invalid");
        }
        return new ReceiptEnvelope(alg, kid, payloadSha256, pubHex, sigHex);
    }

    private static String textField(JsonNode node, String name) {
        JsonNode f = node.get(name);
        if (f == null || !f.isTextual()) {
            throw new IllegalArgumentException("receipt.envelope.json " + name + " must be a string");
        }
        return f.asText();
    }

    public static BundleCheckOutcome verifyBundleArtifacts(Path bdir, BigInteger leafIndex, BigInteger treeSize, byte[] root, byte[][] trustedKeys) {
        Path envPath = bdir.resolve("receipt.envelope.json");
        Path recPath = bdir.resolve("receipt.canonical.json");
        Path leafPath = bdir.resolve("receipt.leaf.canonical.json");
        Path proofPath = bdir.resolve("inclusion-proof.txt");

        boolean hasEnv = Files.isRegularFile(envPath);
        boolean hasRec = Files.isRegularFile(recPath);
        boolean hasLeaf = Files.isRegularFile(leafPath);
        boolean hasProof = Files.isRegularFile(proofPath);
        boolean merkleVerified = false;
        boolean receiptVerified = false;
        byte[] rebuiltLeaf = null;

        try {
            if (hasEnv || hasRec) {
                if (!(hasEnv && hasRec)) {
                    return new BundleCheckOutcome(null, Quorum.EXIT_FORMAT, "bundle must contain both receipt.envelope.json and receipt.canonical.json");
                }
                byte[] recRaw = Files.readAllBytes(recPath);
                ReceiptEnvelope env = verifyReceiptEnvelope(Files.readString(envPath, StandardCharsets.UTF_8), recRaw, trustedKeys);
                rebuiltLeaf = rebuildSignedReceiptLeaf(env, recRaw);
                receiptVerified = true;
            }
            if (hasLeaf || hasProof) {
                if (!hasProof) {
                    return new BundleCheckOutcome(null, Quorum.EXIT_FORMAT, "bundle has receipt.leaf.canonical.json without inclusion-proof.txt");
                }
                byte[] leafBytes;
                if (hasLeaf) {
                    leafBytes = Files.readAllBytes(leafPath);
                    if (rebuiltLeaf != null && !Arrays.equals(rebuiltLeaf, leafBytes)) {
                        return new BundleCheckOutcome(null, Quorum.EXIT_CRYPTO, "rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json");
                    }
                } else if (rebuiltLeaf != null) {
                    leafBytes = rebuiltLeaf;
                } else {
                    return new BundleCheckOutcome(null, Quorum.EXIT_FORMAT, "bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope");
                }
                List<byte[]> proof = parseInclusionProof(Files.readString(proofPath, StandardCharsets.UTF_8));
                if (!verifyInclusionRfc9162(leafBytes, leafIndex, treeSize, proof, root)) {
                    return new BundleCheckOutcome(null, Quorum.EXIT_CRYPTO, "Merkle inclusion proof verification failed");
                }
                merkleVerified = true;
            }
        } catch (IOException e) {
            return new BundleCheckOutcome(null, Quorum.EXIT_READ, e.getMessage());
        } catch (IllegalArgumentException e) {
            return new BundleCheckOutcome(null, Quorum.EXIT_FORMAT, e.getMessage());
        } catch (IllegalStateException e) {
            var msg = e.getMessage();
            int code = (msg != null && (msg.contains("not trusted") || msg.contains("no trust keys provided"))) ? Quorum.EXIT_POLICY : Quorum.EXIT_CRYPTO;
            return new BundleCheckOutcome(null, code, msg);
        }

        Tsa.TsaOutcome tsaOut = Tsa.verifyBundleTsaTokens(bdir, root);
        if (tsaOut.error() != null) {
            return new BundleCheckOutcome(null, tsaOut.exitCode(), tsaOut.error());
        }
        String tsaStatus = tsaOut.status();

        return new BundleCheckOutcome(new BundleVerification(merkleVerified, receiptVerified, tsaStatus), 0, null);
    }
}
