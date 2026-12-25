package com.jsonetech.d2note;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public final class Parser {
    public record LogSignature(String witnessId, byte[] keyId, byte[] signature) {}
    public record Cosignature(String witnessId, byte type, byte[] keyId, byte[] timestamp, byte[] signature, byte[] payload, boolean verified) {}

    public static final class CheckpointNote {
        public String origin = "";
        public BigInteger treeSize = BigInteger.ZERO;
        public byte[] root = new byte[0];
        public byte[] canonicalText = new byte[0];
        public LogSignature logSignature;
        public boolean logSignatureVerified;
        public final List<Cosignature> cosignatures = new ArrayList<>();
        public boolean isLegacy;
        public int operatorsDistinctCount;
        public int verifiedOperatorsCount;

        public int distinctCosignatures() {
            if (operatorsDistinctCount > 0 || cosignatures.isEmpty()) return operatorsDistinctCount;
            Set<String> seen = new HashSet<>();
            for (Cosignature c : cosignatures) {
                if (c.type() == Crypto.PAYLOAD_TYPE_ED25519 || c.type() == Crypto.PAYLOAD_TYPE_MLDSA44) {
                    seen.add(c.witnessId());
                }
            }
            return seen.size();
        }

        public int verifiedCosignatures() {
            return verifiedOperatorsCount;
        }
    }

    private static final BigInteger MAX_U64 = new BigInteger("18446744073709551615");

    private Parser() {}

    public static String normalizeLineEndings(String text) {
        return text.replace("\r\n", "\n").replace("\r", "\n");
    }

    public static String[] splitNoteLines(String text) {
        String normalized = normalizeLineEndings(text);
        String[] raw = normalized.split("\n", -1);
        if (raw.length > 0 && raw[raw.length - 1].isEmpty()) {
            return Arrays.copyOf(raw, raw.length - 1);
        }
        return raw;
    }

    public static CheckpointNote parseNoteD2(String text) {
        String[] lines = splitNoteLines(text);
        if (lines.length < 3) {
            throw new IllegalArgumentException("checkpoint.note is truncated");
        }

        String origin = lines[0];
        String treeSizeStr = lines[1];
        String rootB64 = lines[2];

        CheckpointNote note = new CheckpointNote();
        if (origin.startsWith("nexus-zt.tlog/v1/")) {
            note.isLegacy = true;
            note.origin = origin;
            return note;
        }
        note.origin = origin;

        if (treeSizeStr.isEmpty()) {
            throw new IllegalArgumentException("checkpoint.note tree_size is empty");
        }
        for (int i = 0; i < treeSizeStr.length(); i++) {
            char c = treeSizeStr.charAt(i);
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("checkpoint.note tree_size is not a decimal u64");
            }
        }
        if (treeSizeStr.length() > 1 && treeSizeStr.charAt(0) == '0') {
            throw new IllegalArgumentException("checkpoint.note tree_size has leading zeros");
        }
        BigInteger treeSize = new BigInteger(treeSizeStr);
        if (treeSize.compareTo(MAX_U64) > 0) {
            throw new IllegalArgumentException("checkpoint.note tree_size overflows u64");
        }
        note.treeSize = treeSize;

        byte[] rootBytes;
        try {
            rootBytes = Crypto.decodeBase64Strict(rootB64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("checkpoint.note root_b64 is not valid base64: " + e.getMessage(), e);
        }
        if (rootBytes.length != 32) {
            throw new IllegalArgumentException("checkpoint.note root_b64 does not decode to 32 bytes");
        }
        note.root = rootBytes;
        note.canonicalText = (origin + "\n" + treeSizeStr + "\n" + rootB64 + "\n").getBytes(StandardCharsets.UTF_8);
        return note;
    }

    public static void processSignatures(CheckpointNote note, String[] sigLines, Policy policy) {
        if (sigLines.length == 0) return;
        if (!sigLines[0].trim().isEmpty()) {
            throw new IllegalArgumentException("checkpoint.note requires a blank line before the signature lines");
        }

        Set<String> seenWitnesses = new HashSet<>();
        Set<String> seenOperators = new HashSet<>();
        Set<String> verifiedOperators = new HashSet<>();
        boolean seenLogSig = false;

        for (int i = 1; i < sigLines.length; i++) {
            String line = sigLines[i];
            if (line.isEmpty()) {
                throw new IllegalArgumentException("blank line inside signature section");
            }
            if (line.length() < 2 || line.charAt(0) != Crypto.EM_DASH || line.charAt(1) != ' ') {
                throw new IllegalArgumentException("invalid D2 signature line '" + line + "'");
            }

            String rest = line.substring(2);
            int idx = rest.indexOf(' ');
            if (idx < 0) {
                throw new IllegalArgumentException("invalid D2 signature line '" + line + "'");
            }
            String wid = rest.substring(0, idx);
            String b64 = rest.substring(idx + 1);

            try {
                Crypto.validateWitnessId(wid);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("invalid D2 signature line '" + line + "'", e);
            }

            byte[] payload;
            try {
                payload = Crypto.decodeBase64Strict(b64);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("signature payload of " + wid + " is not base64: " + e.getMessage(), e);
            }

            byte typ;
            try {
                typ = Crypto.classifyPayload(payload);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("invalid D2 signature line '" + line + "'", e);
            }

            if (typ == Crypto.PAYLOAD_TYPE_LOG) {
                if (!wid.equals(note.origin)) {
                    throw new IllegalArgumentException("log signature witness_id does not match origin");
                }
                if (seenLogSig) continue;
                seenLogSig = true;

                byte[] keyId = Arrays.copyOfRange(payload, 0, 4);
                byte[] sig = Arrays.copyOfRange(payload, 4, 68);
                if (policy != null) {
                    Policy.LogVkey logVkey = policy.logVkeyForOrigin(note.origin);
                    if (logVkey == null) {
                        throw new IllegalStateException("log signature required but no log key declared in policy for origin " + note.origin);
                    }
                    byte[] expectedKeyId = Crypto.deriveKeyId(wid, Crypto.PAYLOAD_TYPE_LOG, logVkey.publicKey());
                    if (!Crypto.keyIdEqual(keyId, expectedKeyId)) {
                        throw new IllegalStateException("log signature key_id mismatch for origin " + note.origin);
                    }
                    if (!Crypto.verifyEd25519(wid, sig, note.canonicalText, logVkey.publicKey())) {
                        throw new IllegalStateException("log signature invalid for origin " + note.origin);
                    }
                    note.logSignatureVerified = true;
                }

                note.logSignature = new LogSignature(wid, keyId, sig);
            } else if (typ == Crypto.PAYLOAD_TYPE_ED25519) {
                if (!seenWitnesses.add(wid)) continue;
                String declaredOp = policy != null ? policy.operatorForWitness(wid) : "";
                String op = !declaredOp.isEmpty() ? declaredOp : wid;
                seenOperators.add(op);

                byte[] keyId = Arrays.copyOfRange(payload, 0, 4);
                byte[] tsBytes = Arrays.copyOfRange(payload, 4, 12);
                long ts = Crypto.readUint64BE(payload, 4);
                byte[] sig = Arrays.copyOfRange(payload, 12, 76);
                byte[] msg = Crypto.buildCosignatureMessage(ts, note.canonicalText);

                boolean verified = false;
                byte[] pubKey = policy != null ? policy.witnessPublicKey(wid) : null;
                if (pubKey != null) {
                    byte[] expectedKeyId = Crypto.deriveKeyId(wid, Crypto.PAYLOAD_TYPE_ED25519, pubKey);
                    if (!Crypto.keyIdEqual(keyId, expectedKeyId)) {
                        throw new IllegalStateException("cosignature key_id mismatch for " + wid);
                    }
                    verified = Crypto.verifyEd25519(wid, sig, msg, pubKey);
                }
                if (verified) verifiedOperators.add(op);
                note.cosignatures.add(new Cosignature(wid, Crypto.PAYLOAD_TYPE_ED25519, keyId, tsBytes, sig, payload, verified));
            } else if (typ == Crypto.PAYLOAD_TYPE_MLDSA44) {
                if (!seenWitnesses.add(wid)) continue;
                String declaredOp = policy != null ? policy.operatorForWitness(wid) : "";
                String op = !declaredOp.isEmpty() ? declaredOp : wid;
                seenOperators.add(op);

                byte[] keyId = Arrays.copyOfRange(payload, 0, 4);
                byte[] tsBytes = Arrays.copyOfRange(payload, 4, 12);
                long ts = Crypto.readUint64BE(payload, 4);
                byte[] sig = Arrays.copyOfRange(payload, 12, 12 + Crypto.MLDSA44_SIG_SIZE);
                byte[] msg = Crypto.buildCosignatureMessage(ts, note.canonicalText);

                boolean verified = false;
                byte[] pubKey = policy != null ? policy.witnessPublicKey(wid) : null;
                if (pubKey != null) {
                    byte[] expectedKeyId = Crypto.deriveKeyId(wid, Crypto.PAYLOAD_TYPE_MLDSA44, pubKey);
                    if (!Crypto.keyIdEqual(keyId, expectedKeyId)) {
                        throw new IllegalStateException("cosignature key_id mismatch for " + wid);
                    }
                    verified = Crypto.verifyMlDsa44(wid, sig, msg, pubKey);
                }
                if (verified) verifiedOperators.add(op);
                note.cosignatures.add(new Cosignature(
                    wid,
                    Crypto.PAYLOAD_TYPE_MLDSA44,
                    keyId,
                    tsBytes,
                    sig,
                    payload,
                    verified
                ));
            }
        }

        note.operatorsDistinctCount = seenOperators.size();
        note.verifiedOperatorsCount = verifiedOperators.size();
    }
}
