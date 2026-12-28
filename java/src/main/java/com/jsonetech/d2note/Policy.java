package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class Policy {
    public record LogVkey(String origin, byte[] keyId, byte[] publicKey) {}
    public record WitnessPolicy(String name, String operator, byte[] publicKey) {}

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public final List<LogVkey> logVkeys = new ArrayList<>();
    public final List<WitnessPolicy> witnesses = new ArrayList<>();
    public final List<byte[]> receiptKeys = new ArrayList<>();

    public LogVkey logVkeyForOrigin(String origin) {
        for (LogVkey lg : logVkeys) {
            if (lg.origin().equals(origin)) return lg;
        }
        return null;
    }

    public String operatorForWitness(String wid) {
        for (WitnessPolicy w : witnesses) {
            if (w.name().equals(wid)) return w.operator();
        }
        return "";
    }

    public byte[] witnessPublicKey(String wid) {
        for (WitnessPolicy w : witnesses) {
            if (w.name().equals(wid)) return w.publicKey();
        }
        return null;
    }

    public byte[][] trustedReceiptKeys() {
        List<byte[]> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        java.util.function.Consumer<byte[]> add = pk -> {
            if (pk.length != 32 || Crypto.isZeroKey(pk)) return;
            String hex = Crypto.bytesToHex(pk);
            if (!seen.add(hex)) return;
            out.add(pk);
        };
        for (byte[] k : receiptKeys) add.accept(k);
        for (LogVkey lg : logVkeys) add.accept(lg.publicKey());
        for (WitnessPolicy w : witnesses) add.accept(w.publicKey());
        return out.toArray(new byte[0][]);
    }

    public static Policy parseJson(String raw) throws IOException {
        JsonNode root = MAPPER.readTree(raw);
        Policy p = new Policy();

        JsonNode logs = root.get("logs");
        if (logs != null && logs.isArray()) {
            Set<String> seenLogs = new HashSet<>();
            for (JsonNode lg : logs) {
                String origin = lg.get("origin").asText();
                if (origin.isEmpty()) throw new IllegalArgumentException("log origin must not be empty");
                if (!seenLogs.add(origin)) throw new IllegalArgumentException("duplicate log origin: " + origin);
                byte[] pk = Crypto.decodePublicKey32(lg.get("public_key").asText());
                if (Crypto.isZeroKey(pk)) throw new IllegalArgumentException("log public_key for " + origin + " must not be all zeros");
                byte[] keyId = Crypto.decodeHex(lg.get("key_id").asText());
                if (keyId.length != 4) {
                    throw new IllegalArgumentException("log key_id for " + origin + " must be 4 hex bytes");
                }
                if (!Crypto.keyIdEqual(keyId, Crypto.deriveKeyId(origin, Crypto.PAYLOAD_TYPE_LOG, pk))) {
                    throw new IllegalArgumentException("log key_id for " + origin + " does not match public_key");
                }
                p.logVkeys.add(new LogVkey(origin, keyId, pk));
            }
        }

        JsonNode wits = root.get("witnesses");
        if (wits != null && wits.isArray()) {
            Set<String> seenNames = new HashSet<>();
            Set<String> seenKeys = new HashSet<>();
            for (JsonNode w : wits) {
                String name = w.get("name").asText();
                String operator = w.get("operator").asText();
                if (name.isEmpty()) throw new IllegalArgumentException("witness name must not be empty");
                if (!seenNames.add(name)) throw new IllegalArgumentException("duplicate witness name: " + name);
                byte[] pk = Crypto.decodeWitnessPublicKey(w.get("vkey").asText());
                if (Crypto.isZeroKey(pk)) throw new IllegalArgumentException("witness vkey for " + name + " must not be all zeros");
                if (!seenKeys.add(Crypto.bytesToHex(pk))) throw new IllegalArgumentException("duplicate witness public key for " + name);
                p.witnesses.add(new WitnessPolicy(name, operator, pk));
            }
        }

        JsonNode rk = root.get("receipt_keys");
        if (rk != null && rk.isArray()) {
            for (JsonNode node : rk) {
                byte[] pk = Crypto.decodePublicKey32(node.asText());
                if (Crypto.isZeroKey(pk)) throw new IllegalArgumentException("invalid receipt_keys entry: zero key");
                p.receiptKeys.add(pk);
            }
        }

        return p;
    }

    public static Policy load(Path path) throws IOException {
        return parseJson(Files.readString(path, StandardCharsets.UTF_8));
    }

    public static Map<String, byte[]> readWitnessKeysDir(Path dir) throws IOException {
        Map<String, byte[]> keys = new HashMap<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(dir, "*.hex")) {
            for (Path entry : stream) {
                if (!Files.isRegularFile(entry)) continue;
                String name = entry.getFileName().toString();
                String wid = name.substring(0, name.length() - 4);
                try {
                    String content = Files.readString(entry, StandardCharsets.UTF_8)
                        .replace("\r\n", "")
                        .replace("\r", "")
                        .replace("\n", "")
                        .trim();
                    keys.put(wid, Crypto.decodeWitnessPublicKey(content));
                } catch (Exception ignored) {}
            }
        }
        return keys;
    }

    public static Policy mergeWitnessKeys(Policy policy, Map<String, byte[]> keys) {
        if (keys.isEmpty()) return policy;
        Policy merged = new Policy();
        if (policy != null) {
            merged.logVkeys.addAll(policy.logVkeys);
            merged.witnesses.addAll(policy.witnesses);
        }
        Set<String> existing = new HashSet<>();
        for (WitnessPolicy w : merged.witnesses) existing.add(w.name());
        for (Map.Entry<String, byte[]> e : keys.entrySet()) {
            if (existing.contains(e.getKey())) continue;
            merged.witnesses.add(new WitnessPolicy(e.getKey(), e.getKey(), e.getValue()));
        }
        return merged;
    }
}
