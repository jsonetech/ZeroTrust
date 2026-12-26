// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Offline validator for NexusZT Auditor Evidence Pack manifests (schemaVersion "1.0").
 */
public final class EvidencePack {
    private static final ObjectMapper MAPPER = new ObjectMapper();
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

    public static JsonNode parse(byte[] raw) throws IOException {
        JsonNode root = MAPPER.readTree(raw);
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("evidence pack JSON must be an object");
        }
        if (root.has("manifest") && root.get("manifest").isObject()) {
            root = root.get("manifest");
        }
        String sv = text(root, "schemaVersion");
        if (sv.isEmpty()) {
            throw new IllegalArgumentException("missing schemaVersion");
        }
        return root;
    }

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

    public static Verdict verify(JsonNode manifest) {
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
            errors.isEmpty(), sysId, sysVersion, retClass,
            complianceCount, envelopeCount, reportCount, outOfEnvelopeCount,
            sealId, warnings, errors
        );
    }

    public static int runCli(String[] args) throws IOException {
        boolean jsonOut = false;
        String file = null;
        for (String a : args) {
            if ("--json".equals(a)) jsonOut = true;
            else if (file == null) file = a;
            else {
                System.err.println("unexpected argument: " + a);
                return 2;
            }
        }
        if (file == null) {
            System.err.println("usage: verify-d2 --evidence-pack <manifest.json> [--json]");
            return 2;
        }
        byte[] raw;
        try {
            raw = Files.readAllBytes(Path.of(file));
        } catch (IOException e) {
            System.err.println("FAIL: read manifest: " + e.getMessage());
            return 3;
        }
        JsonNode manifest;
        try {
            manifest = parse(raw);
        } catch (Exception e) {
            System.err.println("FAIL: " + e.getMessage());
            return 4;
        }
        Verdict v = verify(manifest);
        if (jsonOut) {
            System.out.println(MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(v));
        } else if (v.ok()) {
            System.out.printf("OK: %s@%s (%d articles, %d envelopes, %d reports, %d drift warnings)%n",
                v.systemId(), v.systemVersion(), v.complianceCount(),
                v.envelopeCount(), v.testReportCount(), v.outOfEnvelopeCount());
        } else {
            System.err.println("FAIL: " + String.join("; ", v.errors()));
        }
        return v.ok() ? 0 : 4;
    }
}
