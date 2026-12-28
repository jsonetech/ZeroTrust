package com.jsonetech.d2note;

import java.math.BigInteger;
import java.util.Arrays;

public final class Quorum {
    public static final int EXIT_OK = 0;
    public static final int EXIT_USAGE = 2;
    public static final int EXIT_READ = 3;
    public static final int EXIT_FORMAT = 4;
    public static final int EXIT_CRYPTO = 10;
    public static final int EXIT_QUORUM = 17;
    public static final int EXIT_POLICY = 18;

    public record VerdictOutput(
        boolean ok,
        String status,
        int exit_code,
        String origin,
        BigInteger tree_size,
        String root,
        int cosignatures,
        int verified,
        boolean legacy,
        boolean log_verified,
        boolean merkle_verified,
        boolean receipt_verified,
        String tsa_status,
        String message
    ) {
        public VerdictOutput(
            boolean ok, String status, int exit_code, String origin, BigInteger tree_size,
            String root, int cosignatures, int verified, boolean legacy, boolean log_verified, String message
        ) {
            this(ok, status, exit_code, origin, tree_size, root, cosignatures, verified, legacy, log_verified, false, false, null, message);
        }
    }

    private Quorum() {}

    public static void verifyRootAgainstJson(Parser.CheckpointNote note, byte[] rootBin, BigInteger treeSizeJson) {
        if (!Arrays.equals(note.root, rootBin)) {
            throw new IllegalStateException("checkpoint.note root differs from root.bin");
        }
        if (!note.treeSize.equals(treeSizeJson)) {
            throw new IllegalStateException("checkpoint.note tree_size " + note.treeSize + " differs from checkpoint.json " + treeSizeJson);
        }
    }

    public static void validateLeafIndex(BigInteger leafIndex, BigInteger treeSize) {
        if (leafIndex.compareTo(treeSize) >= 0) {
            throw new IllegalArgumentException("checkpoint.json leaf_index " + leafIndex + " must be less than tree_size " + treeSize);
        }
    }

    public static VerdictOutput verify(Parser.CheckpointNote note, Policy policy, boolean logSignatureVerified, boolean keysProvided, boolean allowUnverified) {
        int cosigs = note.distinctCosignatures();
        int verified = note.verifiedCosignatures();
        String rootHex = Crypto.bytesToHex(note.root);

        if (policy != null && policy.logVkeyForOrigin(note.origin) != null && !logSignatureVerified) {
            return new VerdictOutput(false, "FAIL", EXIT_POLICY, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                "log checkpoint signature required but not verified");
        }

        if (cosigs >= 2 && verified == 0 && keysProvided) {
            return new VerdictOutput(false, "FAIL", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                "at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)");
        }

        if (cosigs >= 2 && verified >= 2) {
            return new VerdictOutput(true, "OK", EXIT_OK, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                "OK: checkpoint.note binds tree_size " + note.treeSize + " and root " + rootHex + " (" + verified + " cosignatures verified offline)");
        }

        if (cosigs >= 2 && verified == 0) {
            if (allowUnverified) {
                return new VerdictOutput(false, "UNVERIFIED", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                    "UNVERIFIED: witness-keys absent: " + cosigs + " cosignatures present, none verified (--allow-unverified)");
            }
            return new VerdictOutput(false, "FAIL", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                "trust keys required: at least 2 witness cosignatures must verify with witness-keys or --policy keys (witness-keys absent)");
        }

        if (cosigs >= 2 && verified >= 1) {
            return new VerdictOutput(false, "FAIL", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                "at least 2 witness cosignatures must verify with witness-keys, verified " + verified);
        }

        if (cosigs < 2) {
            if (!keysProvided && allowUnverified) {
                return new VerdictOutput(false, "UNVERIFIED", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                    "UNVERIFIED: witness-keys absent: " + cosigs + " cosignatures present, none verified (--allow-unverified)");
            }
            if (!keysProvided) {
                return new VerdictOutput(false, "FAIL", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                    "trust keys required: provide witness-keys or --policy keys to verify checkpoint.note");
            }
            return new VerdictOutput(false, "FAIL", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
                "checkpoint.note needs at least 2 witness cosignatures, found " + cosigs);
        }

        return new VerdictOutput(false, "FAIL", EXIT_QUORUM, note.origin, note.treeSize, rootHex, cosigs, verified, false, logSignatureVerified,
            "checkpoint.note verification failed");
    }

    public static int classifyError(String msg) {
        if (msg.contains("log checkpoint signature required") || msg.contains("log signature required but no log key")) {
            return EXIT_POLICY;
        }
        if (msg.contains("log signature invalid") || msg.contains("key_id mismatch") || msg.contains("root differs")) {
            return EXIT_CRYPTO;
        }
        if (msg.contains("at least 2 witness cosignatures") || msg.contains("needs at least 2 witness cosignatures")) {
            return EXIT_QUORUM;
        }
        if (msg.contains("invalid D2 signature line") || msg.contains("blank line") ||
            msg.contains("not base64") || msg.contains("does not match origin") ||
            msg.contains("requires a blank line") || msg.contains("truncated")) {
            return EXIT_FORMAT;
        }
        return EXIT_QUORUM;
    }
}
