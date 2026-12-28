// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.jsonetech.d2note.Policy;

import java.util.ArrayList;
import java.util.List;

/**
 * Server-side trust anchors configured only through startup flags
 * ({@code --trusted-key}, {@code --trusted-policy}). The model can never
 * inject keys through tool arguments.
 *
 * <p>Fail-closed: without trusted keys, {@code verify_d2} and
 * {@code verify_evidence_pack} return UNVERIFIED/FAIL with a non-zero exit
 * code, never OK/0.
 */
public final class ServerConfig {
    private static final List<byte[]> TRUSTED_KEYS = new ArrayList<>();
    private static Policy trustedPolicy;
    private static String trustedPolicyPath;

    private ServerConfig() {}

    /** Live list of trusted Ed25519 receipt keys (server startup anchors). */
    public static List<byte[]> trustedKeys() {
        return TRUSTED_KEYS;
    }

    public static Policy trustedPolicy() {
        return trustedPolicy;
    }

    public static String trustedPolicyPath() {
        return trustedPolicyPath;
    }

    /** Replace the whole server configuration (used by main and by tests). */
    public static void apply(List<byte[]> trustedKeys, Policy trustedPolicy, String trustedPolicyPath) {
        reset();
        if (trustedKeys != null) TRUSTED_KEYS.addAll(trustedKeys);
        ServerConfig.trustedPolicy = trustedPolicy;
        ServerConfig.trustedPolicyPath = trustedPolicyPath;
    }

    /** Clear all trust anchors (used by tests to start from a bare server). */
    public static void reset() {
        TRUSTED_KEYS.clear();
        trustedPolicy = null;
        trustedPolicyPath = null;
    }
}
