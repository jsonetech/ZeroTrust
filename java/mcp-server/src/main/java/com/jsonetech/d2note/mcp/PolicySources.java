// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.jsonetech.d2note.Crypto;
import com.jsonetech.d2note.Policy;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;

/** Merged trust anchors plus the derived trusted receipt keys. */
public final class PolicySources {
    public final Policy policy;
    public final byte[][] trustedReceiptKeys;
    public final boolean keysProvided;

    private PolicySources(Policy policy, byte[][] trustedReceiptKeys, boolean keysProvided) {
        this.policy = policy;
        this.trustedReceiptKeys = trustedReceiptKeys;
        this.keysProvided = keysProvided;
    }

    /**
     * Merge server-side trust anchors (startup flags only) with optional
     * per-call sources: a policy file, a witness-keys dir (verify_d2) and/or
     * a trust-keys dir (verify_evidence_pack). Invalid or unreadable
     * per-call sources are ignored so the server anchors still apply:
     * ignoring sources can never produce OK/0 (fail-closed is preserved).
     *
     * <p>Server {@code --trusted-key} anchors are receipt keys: they
     * authenticate retention seals but never satisfy the witness cosignature
     * quorum of verify_d2.
     */
    public static PolicySources build(String policyFile, String witnessKeysDir, String trustKeysDir) {
        Policy policy = new Policy();
        if (ServerConfig.trustedPolicy() != null) {
            policy.logVkeys.addAll(ServerConfig.trustedPolicy().logVkeys);
            policy.witnesses.addAll(ServerConfig.trustedPolicy().witnesses);
            policy.receiptKeys.addAll(ServerConfig.trustedPolicy().receiptKeys);
        }

        Set<String> seenReceiptKeys = new HashSet<>();
        for (byte[] k : policy.receiptKeys) seenReceiptKeys.add(Crypto.bytesToHex(k));
        for (byte[] key : ServerConfig.trustedKeys()) {
            if (seenReceiptKeys.add(Crypto.bytesToHex(key))) policy.receiptKeys.add(key);
        }

        if (policyFile != null) {
            try {
                Policy loaded = Policy.load(Path.of(policyFile));
                policy.logVkeys.addAll(loaded.logVkeys);
                policy.witnesses.addAll(loaded.witnesses);
                for (byte[] rk : loaded.receiptKeys) {
                    if (seenReceiptKeys.add(Crypto.bytesToHex(rk))) policy.receiptKeys.add(rk);
                }
            } catch (Exception ignored) {
                // Fail-closed: an invalid per-call policy file is ignored;
                // the server-side anchors still apply and cannot be weakened.
            }
        }

        for (String dir : new String[]{witnessKeysDir, trustKeysDir}) {
            if (dir == null) continue;
            try {
                // Note: Policy.mergeWitnessKeys would drop receiptKeys when
                // rebuilding the merged policy, silently discarding server
                // anchors. Merge witness dirs manually so every anchor is
                // preserved.
                var keys = Policy.readWitnessKeysDir(Path.of(dir));
                Set<String> knownWitnesses = new HashSet<>();
                for (var w : policy.witnesses) knownWitnesses.add(w.name());
                for (var entry : keys.entrySet()) {
                    if (knownWitnesses.add(entry.getKey())) {
                        policy.witnesses.add(
                            new Policy.WitnessPolicy(entry.getKey(), entry.getKey(), entry.getValue()));
                    }
                }
            } catch (Exception ignored) {
                // Fail-closed: unreadable per-call key dirs are ignored.
            }
        }

        byte[][] trustedReceiptKeys = policy.trustedReceiptKeys();
        boolean keysProvided = trustedReceiptKeys.length > 0
            || !policy.logVkeys.isEmpty()
            || !policy.witnesses.isEmpty();
        return new PolicySources(policy, trustedReceiptKeys, keysProvided);
    }
}
