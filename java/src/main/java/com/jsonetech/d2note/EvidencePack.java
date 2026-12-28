// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Strict offline validator for NexusZT Auditor Evidence Pack manifests (schemaVersion "1.0").
 *
 * <p>Applies shape invariants plus cryptographic retentionSeal authentication against caller-supplied
 * trust keys (A3-3). Fail-closed on fabricated/tampered packs (exit 18/10). {@code
 * --allow-unverified} opts into an explicit UNVERIFIED status (never OK/0).
 */
public final class EvidencePack {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final byte[] RECEIPT_V12_DOMAIN = "nexus-acp/receipt/v1.2\0".getBytes(StandardCharsets.US_ASCII);
    private static final Set<String> VALID_RISK_TIERS = Set.of(
        "prohibited", "high_risk_annex_i", "high_risk_annex_iii", "limited_art50", "minimal"
    );
    private static final Set<String> VALID_ROLES = Set.of(
        "provider", "deployer", "component_vendor", "rebrander_art25"
    );
    private static final Set<String> VALID_RETENTION_CLASSES = Set.of(
        "six_months", "six_years", "ten_years"
    );

    public record Verdict(
        boolean ok,
        String status,
        int exitCode,
        String systemId,
        String systemVersion,
        String retentionClass,
        int complianceCount,
        int envelopeCount,
        int testReportCount,
        int outOfEnvelopeCount,
        String retentionSealReceiptId,
        List<String> warnings,
        List<String> errors
    ) {}

    private EvidencePack() {}

    // ------------------------------------------------------------------
    // Canonical manifest-byte extraction (exact bytes the seal signs).
    // ------------------------------------------------------------------

    /** Finds the {@code "manifest"} top-level property and returns its exact raw JSON bytes. */
    static byte[] extractManifestBytes(byte[] raw) {
        String needle = "\"manifest\"";
        int idx = indexOf(raw, needle.getBytes(StandardCharsets.UTF_8));
        if (idx < 0) throw new IllegalArgumentException("invalid evidence pack manifest wrapper");
        int i = idx + needle.length();
        while (i < raw.length && isWs(raw[i])) i++;
        if (i >= raw.length || raw[i] != ':') throw new IllegalArgumentException("invalid evidence pack manifest wrapper");
        i++;
        while (i < raw.length && isWs(raw[i])) i++;
        if (i >= raw.length || raw[i] != '{') throw new IllegalArgumentException("invalid evidence pack manifest wrapper");
        int start = i;
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (; i < raw.length; i++) {
            char c = (char) raw[i];
            if (inString) {
                if (escaped) { escaped = false; }
                else if (c == '\\') { escaped = true; }
                else if (c == '"') { inString = false; }
                continue;
            }
            if (c == '"') { inString = true; }
            else if (c == '{') { depth++; }
            else if (c == '}') {
                depth--;
                if (depth == 0) {
                    return Arrays.copyOfRange(raw, start, i + 1);
                }
            }
        }
        throw new IllegalArgumentException("invalid evidence pack manifest wrapper");
    }

    static boolean isWs(byte b) { return b == ' ' || b == '\t' || b == '\r' || b == '\n'; }

    static int indexOf(byte[] haystack, byte[] needle) {
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    // ------------------------------------------------------------------
    // Parse: raw manifest or {manifest, retentionSeal} envelope.
    // ------------------------------------------------------------------

    /** Parses the envelope, returning (manifest JsonNode, seal JsonNode or null, manifest canonical bytes). */
    static ParsedDocument parseDocument(byte[] raw) throws IOException {
        JsonNode root = MAPPER.readTree(raw);
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("evidence pack JSON must be an object");
        }
        JsonNode seal = null;
        byte[] manifestCanon;
        if (root.has("manifest") && root.get("manifest").isObject()) {
            manifestCanon = extractManifestBytes(raw);
            if (root.has("retentionSeal") && root.get("retentionSeal").isObject()) {
                seal = root.get("retentionSeal");
            }
        } else {
            manifestCanon = raw;
        }
        JsonNode manifest = MAPPER.readTree(manifestCanon);
        return new ParsedDocument(manifest, seal, manifestCanon);
    }

    /** Backward-compatible: parse raw manifest or {manifest, retentionSeal} envelope -> manifest JsonNode. */
    public static JsonNode parse(byte[] raw) throws IOException {
        return parseDocument(raw).manifest();
    }

    record ParsedDocument(JsonNode manifest, JsonNode seal, byte[] manifestCanon) {}

    // ------------------------------------------------------------------
    // Shape validation (fail-closed).
    // ------------------------------------------------------------------

    private static String text(JsonNode obj, String field) {
        if (obj == null || !obj.isObject() || !obj.has(field) || !obj.get(field).isTextual()) {
            return "";
        }
        return obj.get(field).asText("");
    }

    private static long num(JsonNode obj, String field) {
        if (obj == null || !obj.isObject() || !obj.has(field) || !obj.get(field).isNumber()) {
            return 0L;
        }
        return obj.get(field).asLong(0L);
    }

    public static Verdict verifyShape(JsonNode manifest) {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        JsonNode system = manifest.has("system") && manifest.get("system").isObject() ? manifest.get("system") : null;
        JsonNode retention = manifest.has("retention") && manifest.get("retention").isObject() ? manifest.get("retention") : null;
        JsonNode envelopes = manifest.has("envelopes") && manifest.get("envelopes").isArray() ? manifest.get("envelopes") : null;
        JsonNode reports = manifest.has("testReports") && manifest.get("testReports").isArray() ? manifest.get("testReports") : null;
        JsonNode articles = manifest.has("complianceArticles") && manifest.get("complianceArticles").isArray() ? manifest.get("complianceArticles") : null;

        String schemaVersion = text(manifest, "schemaVersion");
        String sysId = text(system, "systemId");
        String sysVersion = text(system, "version");
        String sysName = text(system, "name");
        String role = text(system, "role");
        String riskTier = text(system, "riskTier");
        String sysRetention = text(system, "retentionClass");
        String retSysId = text(retention, "systemId");
        String retClass = text(retention, "retentionClass");
        long minRetain = num(retention, "minRetainUntilUnix");
        long exportedAt = num(manifest, "exportedAtUnix");
        String sealId = text(manifest, "retentionSealReceiptId");

        if (!"1.0".equals(schemaVersion)) {
            errors.add("unsupported schemaVersion \"" + schemaVersion + "\" (expected \"1.0\")");
        }
        if (sysId.isBlank()) errors.add("missing system.systemId");
        if (sysVersion.isBlank()) errors.add("missing system.version");
        if (sysName.isBlank()) errors.add("missing system.name");
        if (!VALID_ROLES.contains(role)) errors.add("invalid system.role \"" + role + "\"");
        if (!VALID_RISK_TIERS.contains(riskTier)) errors.add("invalid system.riskTier \"" + riskTier + "\"");
        if (!VALID_RETENTION_CLASSES.contains(sysRetention)) {
            errors.add("invalid system.retentionClass \"" + sysRetention + "\"");
        }

        if (system != null && system.has("assessment6_3") && system.get("assessment6_3").isObject()) {
            JsonNode assess = system.get("assessment6_3");
            boolean profiling = assess.has("performsProfiling") && assess.get("performsProfiling").asBoolean(false);
            String exemption = text(assess, "exemption");
            if (profiling && !exemption.isEmpty() && !"none".equals(exemption)) {
                errors.add("profiling excludes Art. 6(3) exemption");
            }
        }
        boolean blockedDeploy = system != null && system.has("blockedDeploy") && system.get("blockedDeploy").asBoolean(false);
        if ("prohibited".equals(riskTier) && !blockedDeploy) {
            errors.add("prohibited system must set blockedDeploy=true");
        }

        if (!retSysId.equals(sysId)) errors.add("retention.systemId does not match system.systemId");
        if (!VALID_RETENTION_CLASSES.contains(retClass)) {
            errors.add("invalid retention.retentionClass \"" + retClass + "\"");
        }
        if (minRetain < exportedAt) errors.add("retention.minRetainUntilUnix precedes exportedAtUnix");
        if (sealId.isBlank()) errors.add("missing retentionSealReceiptId");

        int complianceCount = articles != null ? articles.size() : 0;
        if (articles == null || articles.isEmpty()) {
            errors.add("missing complianceArticles");
        } else {
            Set<String> seen = new HashSet<>();
            for (JsonNode art : articles) {
                String value = art.isTextual() ? art.asText("") : "";
                if (value.isBlank()) errors.add("empty entry in complianceArticles");
                else if (!seen.add(value)) errors.add("duplicate entry \"" + value + "\" in complianceArticles");
            }
        }

        Set<String> envIds = new HashSet<>();
        int envelopeCount = envelopes != null ? envelopes.size() : 0;
        if (envelopes != null) {
            for (JsonNode env : envelopes) {
                if (!env.isObject()) { errors.add("invalid change envelope entry"); continue; }
                JsonNode payload = env.has("payload") && env.get("payload").isObject() ? env.get("payload") : null;
                String eid = text(payload, "envelopeId");
                String rid = text(env, "receiptId");
                if (eid.isEmpty() || rid.isEmpty()) {
                    errors.add("change envelope missing receiptId or envelopeId");
                    continue;
                }
                if (!text(payload, "systemId").equals(sysId)) {
                    errors.add("envelope \"" + eid + "\" belongs to different systemId");
                }
                envIds.add(eid);
            }
        }

        int reportCount = reports != null ? reports.size() : 0;
        int outOfEnvelopeCount = 0;
        if (reports != null) {
            for (JsonNode rep : reports) {
                if (!rep.isObject()) { errors.add("invalid test report entry"); continue; }
                JsonNode payload = rep.has("payload") && rep.get("payload").isObject() ? rep.get("payload") : null;
                String sid = text(payload, "suiteId");
                String rid = text(rep, "receiptId");
                if (sid.isEmpty() || rid.isEmpty()) {
                    errors.add("test report missing receiptId or suiteId");
                    continue;
                }
                if (!text(payload, "systemId").equals(sysId)) {
                    errors.add("test report \"" + sid + "\" belongs to different systemId");
                }
                String envRef = text(payload, "envelopeId");
                if (!envRef.isEmpty() && !envIds.contains(envRef)) {
                    warnings.add("test report \"" + sid + "\" references unknown envelopeId \"" + envRef + "\"");
                }
                if (payload != null && payload.has("withinEnvelope")
                    && payload.get("withinEnvelope").isBoolean()
                    && !payload.get("withinEnvelope").asBoolean()) {
                    outOfEnvelopeCount++;
                    warnings.add("test report \"" + sid + "\" breached change envelope");
                }
            }
        }

        return new Verdict(
            errors.isEmpty(), null, 0,
            sysId, sysVersion, retClass,
            complianceCount, envelopeCount, reportCount, outOfEnvelopeCount,
            sealId, warnings, errors
        );
    }

    // Backward-compatible shape-only verification (no seal crypto).
    public static Verdict verify(JsonNode manifest) {
        return verifyShape(manifest);
    }

    // ------------------------------------------------------------------
    // Retention seal cryptographic verification.
    // ------------------------------------------------------------------

    /** Returns (exitCode, errorOrNull): 18 trust/policy, 10 crypto, 0 success. */
    static int[] verifyRetentionSeal(JsonNode manifest, JsonNode seal, byte[] manifestCanon, byte[][] trustedKeys) {
        if (trustedKeys == null || trustedKeys.length == 0) {
            return new int[]{18, 0}; // code=18, error carried by convention below
        }
        // We return errors via a small holder; use negative code to signal "message needed".
        return verifyRetentionSeal0(manifest, seal, manifestCanon, trustedKeys);
    }

    static SealResult verifyRetentionSeal0(JsonNode manifest, JsonNode seal, byte[] manifestCanon, byte[][] trustedKeys) {
        if (trustedKeys == null || trustedKeys.length == 0) {
            return new SealResult(18, "evidence pack requires trust keys (--policy receipt_keys/logs or --trust-keys)");
        }
        if (seal == null) {
            return new SealResult(10, "missing signed retentionSeal: evidence pack cannot be authenticated");
        }
        if (!"Ed25519".equals(text(seal, "alg"))) {
            return new SealResult(10, "retentionSeal alg must be Ed25519");
        }
        String receiptId = text(seal, "receiptId");
        if (receiptId.isEmpty() || !receiptId.equals(text(manifest, "retentionSealReceiptId"))) {
            return new SealResult(10, "retentionSeal receiptId does not match manifest retentionSealReceiptId");
        }
        String pubHex = text(seal, "publicKeyHex");
        String kid = text(seal, "kid");
        String payloadSha = text(seal, "payloadSha256");
        String sigHex = text(seal, "signatureHex");
        if (pubHex.length() != 64 || !isLowercaseHex(pubHex)
            || kid.length() != 16 || !isLowercaseHex(kid)
            || payloadSha.length() != 64 || !isLowercaseHex(payloadSha)
            || sigHex.length() != 128 || !isLowercaseHex(sigHex)) {
            return new SealResult(10, "retentionSeal has invalid hex fields");
        }
        byte[] pubKey;
        try {
            pubKey = Crypto.decodeHex(pubHex);
        } catch (Exception e) {
            return new SealResult(10, "retentionSeal publicKeyHex is invalid or all-zero");
        }
        if (pubKey.length != 32 || Crypto.isZeroKey(pubKey)) {
            return new SealResult(10, "retentionSeal publicKeyHex is invalid or all-zero");
        }
        boolean trusted = false;
        for (byte[] tk : trustedKeys) {
            if (Arrays.equals(tk, pubKey)) { trusted = true; break; }
        }
        if (!trusted) {
            return new SealResult(18, "retentionSeal publicKeyHex is not trusted by policy or trust-keys");
        }
        String expectedKid = Crypto.bytesToHex(Arrays.copyOf(Crypto.sha256(pubKey), 8));
        if (!expectedKid.equals(kid)) {
            return new SealResult(10, "retentionSeal kid differs from SHA-256(publicKey)[:8]");
        }
        String manifestHash = Crypto.bytesToHex(Crypto.sha256(manifestCanon));
        if (!manifestHash.equals(payloadSha)) {
            return new SealResult(10, "retentionSeal payloadSha256 differs from manifest hash");
        }
        byte[] sig;
        try {
            sig = Crypto.decodeHex(sigHex);
        } catch (Exception e) {
            return new SealResult(10, "retentionSeal signatureHex decode failed");
        }
        if (sig.length != 64) {
            return new SealResult(10, "retentionSeal signatureHex decode failed");
        }
        byte[] msg = new byte[RECEIPT_V12_DOMAIN.length + manifestCanon.length];
        System.arraycopy(RECEIPT_V12_DOMAIN, 0, msg, 0, RECEIPT_V12_DOMAIN.length);
        System.arraycopy(manifestCanon, 0, msg, RECEIPT_V12_DOMAIN.length, manifestCanon.length);
        if (!Crypto.verifyEd25519("retentionSeal", sig, msg, pubKey)) {
            return new SealResult(10, "retentionSeal Ed25519 signature invalid");
        }
        return new SealResult(0, null);
    }

    static boolean isLowercaseHex(String s) {
        if (s.isEmpty()) return false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    record SealResult(int code, String error) {}

    // ------------------------------------------------------------------
    // Strict verification: shape + seal crypto.
    // ------------------------------------------------------------------

    public static Verdict verifyEvidencePackStrict(JsonNode manifest, JsonNode seal, byte[] manifestCanon, byte[][] trustedKeys, boolean allowUnverified) {
        Verdict v = verifyShape(manifest);
        SealResult sr = verifyRetentionSeal0(manifest, seal, manifestCanon, trustedKeys);
        if (sr.error() != null) {
            if (allowUnverified && (sr.code() == 18 || sr.error().contains("missing signed retentionSeal"))) {
                List<String> unverifiedErrors = new ArrayList<>(v.errors());
                unverifiedErrors.add("UNVERIFIED: " + sr.error() + " (--allow-unverified)");
                v = new Verdict(
                    true, "UNVERIFIED", 18,
                    v.systemId(), v.systemVersion(), v.retentionClass(),
                    v.complianceCount(), v.envelopeCount(), v.testReportCount(), v.outOfEnvelopeCount(),
                    v.retentionSealReceiptId(), v.warnings(), unverifiedErrors
                );
            } else {
                List<String> errs = new ArrayList<>(v.errors());
                errs.add(sr.error());
                v = new Verdict(
                    false, "FAIL", sr.code(),
                    v.systemId(), v.systemVersion(), v.retentionClass(),
                    v.complianceCount(), v.envelopeCount(), v.testReportCount(), v.outOfEnvelopeCount(),
                    v.retentionSealReceiptId(), v.warnings(), errs
                );
            }
        } else if (v.status() == null) {
            if (v.errors().size() > 0) {
                v = new Verdict(
                    false, "FAIL", 4,
                    v.systemId(), v.systemVersion(), v.retentionClass(),
                    v.complianceCount(), v.envelopeCount(), v.testReportCount(), v.outOfEnvelopeCount(),
                    v.retentionSealReceiptId(), v.warnings(), v.errors()
                );
            } else {
                v = new Verdict(
                    true, "OK", 0,
                    v.systemId(), v.systemVersion(), v.retentionClass(),
                    v.complianceCount(), v.envelopeCount(), v.testReportCount(), v.outOfEnvelopeCount(),
                    v.retentionSealReceiptId(), v.warnings(), v.errors()
                );
            }
        }
        boolean ok = "OK".equals(v.status()) && v.errors().isEmpty();
        return new Verdict(
            ok, v.status(), v.exitCode(),
            v.systemId(), v.systemVersion(), v.retentionClass(),
            v.complianceCount(), v.envelopeCount(), v.testReportCount(), v.outOfEnvelopeCount(),
            v.retentionSealReceiptId(), v.warnings(), v.errors()
        );
    }

    // ------------------------------------------------------------------
    // CLI.
    // ------------------------------------------------------------------

    public static int runCli(String[] args) throws IOException {
        boolean jsonOut = false;
        String file = null;
        String policyFile = null;
        String trustKeysDir = null;
        boolean allowUnverified = false;
        for (String a : args) {
            switch (a) {
                case "--json" -> jsonOut = true;
                case "--policy" -> { /* handled below via index */ }
                case "--trust-keys" -> { /* handled below via index */ }
                case "--allow-unverified" -> allowUnverified = true;
                default -> {
                    if (a.startsWith("-")) {
                        System.err.println("FAIL: unknown flag: " + a);
                        return 2;
                    }
                    if (file == null) file = a;
                    else {
                        System.err.println("unexpected argument: " + a);
                        return 2;
                    }
                }
            }
        }
        // Handle valued flags (--policy <file>, --trust-keys <dir>)
        for (int i = 0; i < args.length; i++) {
            if ("--policy".equals(args[i])) {
                if (i + 1 >= args.length) { System.err.println("FAIL: --policy requires a file path"); return 2; }
                policyFile = args[++i];
            } else if ("--trust-keys".equals(args[i])) {
                if (i + 1 >= args.length) { System.err.println("FAIL: --trust-keys requires a directory path"); return 2; }
                trustKeysDir = args[++i];
            }
        }
        if (file == null) {
            System.err.println("usage: verify-d2 --evidence-pack <pack-dir|manifest.json> [--policy <file>] [--trust-keys <dir>] [--allow-unverified] [--json]");
            return 2;
        }

        Policy policy = null;
        if (policyFile != null) {
            try { policy = Policy.load(Path.of(policyFile)); }
            catch (IOException e) { System.err.println("FAIL: policy not readable: " + e.getMessage()); return 3; }
            catch (Exception e) { System.err.println("FAIL: policy invalid: " + e.getMessage()); return 4; }
        }
        if (trustKeysDir != null) {
            try {
                java.util.Map<String, byte[]> keys = Policy.readWitnessKeysDir(Path.of(trustKeysDir));
                policy = Policy.mergeWitnessKeys(policy, keys);
            } catch (IOException e) { System.err.println("FAIL: trust-keys/ not readable: " + e.getMessage()); return 3; }
        }
        byte[][] trustedKeys = policy == null ? new byte[0][] : policy.trustedReceiptKeys();

        boolean isDir = Files.isDirectory(Path.of(file));
        byte[] raw;
        if (isDir) {
            raw = null;
            for (String name : new String[]{"manifest.json", "evidence-pack.json"}) {
                Path cand = Path.of(file, name);
                if (Files.isRegularFile(cand)) {
                    try { raw = Files.readAllBytes(cand); } catch (IOException ignored) { raw = null; }
                    if (raw != null) break;
                }
            }
            if (raw == null) {
                System.err.println("FAIL: manifest.json not found in evidence pack directory");
                return 3;
            }
        } else {
            try { raw = Files.readAllBytes(Path.of(file)); }
            catch (IOException e) { System.err.println("FAIL: read manifest: " + e.getMessage()); return 3; }
        }

        ParsedDocument pd;
        try { pd = parseDocument(raw); }
        catch (Exception e) { System.err.println("FAIL: " + e.getMessage()); return 4; }

        // A separate retentionSeal.json in a pack directory takes priority over a wrapper seal.
        if (isDir) {
            Path sealCand = Path.of(file, "retentionSeal.json");
            if (Files.isRegularFile(sealCand)) {
                try {
                    byte[] sealRaw = Files.readAllBytes(sealCand);
                    JsonNode fileSeal = MAPPER.readTree(sealRaw);
                    if (fileSeal != null && fileSeal.isObject()) {
                        pd = new ParsedDocument(pd.manifest(), fileSeal, pd.manifestCanon());
                    }
                } catch (IOException e) { System.err.println("FAIL: invalid retentionSeal.json: " + e.getMessage()); return 4; }
            }
        }

        Verdict verdict = verifyEvidencePackStrict(pd.manifest(), pd.seal(), pd.manifestCanon(), trustedKeys, allowUnverified);
        if (jsonOut) {
            System.out.println(MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(verdict));
        } else if (verdict.ok()) {
            System.out.printf("OK: %s@%s (%d articles, %d envelopes, %d reports, %d drift warnings)%n",
                verdict.systemId(), verdict.systemVersion(), verdict.complianceCount(),
                verdict.envelopeCount(), verdict.testReportCount(), verdict.outOfEnvelopeCount());
        } else {
            System.err.println("FAIL: " + String.join("; ", verdict.errors()));
        }
        return verdict.exitCode();
    }
}
