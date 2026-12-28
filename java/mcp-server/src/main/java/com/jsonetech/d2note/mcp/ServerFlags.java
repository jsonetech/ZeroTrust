// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.jsonetech.d2note.Crypto;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Parses the server startup flags (read-only trust configuration). */
public final class ServerFlags {
    private static final Pattern HEX64 = Pattern.compile("^[0-9a-fA-F]{64}$");

    /** Flags parsed from the command line. */
    public static final class ParsedFlags {
        public final List<byte[]> trustedKeys = new ArrayList<>();
        public String trustedPolicyPath;
        public boolean parseOnly;
        public boolean helpRequested;
    }

    private ServerFlags() {}

    /**
     * Parse server startup flags. Supports both {@code --flag VALUE} and
     * {@code --flag=VALUE} forms.
     *
     * @throws IllegalArgumentException on invalid input
     */
    public static ParsedFlags parseServerArgs(String[] argv) {
        ParsedFlags flags = new ParsedFlags();
        for (int i = 0; i < argv.length; i++) {
            String arg = argv[i];
            if ("--trusted-key".equals(arg) || arg.startsWith("--trusted-key=")) {
                String raw = flagValue(argv, i, arg, "--trusted-key", "a 64-hex Ed25519 public key").trim();
                if (!HEX64.matcher(raw).matches()) {
                    throw new IllegalArgumentException(
                        "invalid --trusted-key '" + raw + "' (must be 64 hex chars, 32 bytes, non-zero)");
                }
                byte[] key = Crypto.decodeHex(raw);
                if (Crypto.isZeroKey(key)) {
                    throw new IllegalArgumentException("invalid --trusted-key '" + raw + "' (must be non-zero)");
                }
                flags.trustedKeys.add(key);
                i = skipValue(argv, i, arg);
            } else if ("--trusted-policy".equals(arg) || arg.startsWith("--trusted-policy=")) {
                String path = flagValue(argv, i, arg, "--trusted-policy", "a file path");
                if (path.isEmpty()) {
                    throw new IllegalArgumentException("--trusted-policy requires a file path");
                }
                flags.trustedPolicyPath = path;
                i = skipValue(argv, i, arg);
            } else if ("--parse-only".equals(arg)) {
                flags.parseOnly = true;
            } else if ("-h".equals(arg) || "--help".equals(arg)) {
                flags.helpRequested = true;
            } else {
                throw new IllegalArgumentException("unknown flag: " + arg);
            }
        }
        return flags;
    }

    /** Resolve {@code --flag VALUE} and {@code --flag=VALUE}; returns the value. */
    private static String flagValue(String[] argv, int i, String arg, String prefix, String what) {
        if (arg.startsWith(prefix + "=")) {
            return arg.substring(prefix.length() + 1);
        }
        if (i + 1 >= argv.length) {
            throw new IllegalArgumentException(prefix + " requires " + what);
        }
        return argv[i + 1];
    }

    /** Advance the loop index past a separated flag value (no-op for --flag=VALUE). */
    private static int skipValue(String[] argv, int i, String arg) {
        return arg.contains("=") ? i : i + 1;
    }
}
