// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.jsonetech.d2note.Bundle;
import com.jsonetech.d2note.EvidencePack;
import com.jsonetech.d2note.Parser;
import com.jsonetech.d2note.Quorum;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** The three read-only MCP tools. All verification is delegated to the d2note engine. */
public final class Tools {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** A tool was called with invalid or missing arguments. */
    public static final class ToolParamException extends Exception {
        public ToolParamException(String message) {
            super(message);
        }
    }

    /** tools/call referenced an unregistered tool. */
    public static final class UnknownToolException extends Exception {
        public UnknownToolException(String message) {
            super(message);
        }
    }

    private Tools() {}

    // ------------------------------------------------------------------
    // verify_d2
    // ------------------------------------------------------------------

    /**
     * Offline D2/C2SP verification over a checkpoint bundle. Fail-closed:
     * without trusted keys the result is FAIL/UNVERIFIED with a non-zero
     * exit code, never ok=true / exit_code 0.
     */
    public static ObjectNode runVerifyD2(JsonNode args) throws ToolParamException {
        String bundleDir = requiredString(args, "bundle_dir", "verify_d2 requires bundle_dir (string)");
        String witnessKeysDir = optionalString(args, "witness_keys_dir", "verify_d2");
        String policyFile = optionalString(args, "policy_file", "verify_d2");
        boolean allowUnverified = boolFlag(args, "allow_unverified");
        // "json" is accepted for schema compatibility; output is always structured.

        Path bdir = Path.of(bundleDir);

        // checkpoint.json
        JsonNode cp;
        try {
            cp = MAPPER.readTree(Files.readString(bdir.resolve("checkpoint.json"), StandardCharsets.UTF_8));
        } catch (JsonProcessingException e) {
            return d2Fail(Quorum.EXIT_FORMAT, "checkpoint.json invalid JSON: " + e.getMessage());
        } catch (IOException e) {
            return d2Fail(Quorum.EXIT_READ, "checkpoint.json not readable: " + e.getMessage());
        }
        if (cp == null || !cp.isObject()) {
            return d2Fail(Quorum.EXIT_FORMAT, "checkpoint.json must be a JSON object");
        }

        JsonNode rootHexNode = cp.get("root");
        String rootHex = rootHexNode != null && rootHexNode.isTextual() ? rootHexNode.asText() : "";
        if (rootHex.length() != 64 || !rootHex.matches("^[0-9a-f]+$")) {
            return d2Fail(Quorum.EXIT_FORMAT, "checkpoint.json root must be 64 lowercase hex characters");
        }
        JsonNode tsNode = cp.get("tree_size");
        JsonNode liNode = cp.get("leaf_index");
        if (tsNode == null || !tsNode.isNumber() || liNode == null || !liNode.isNumber()) {
            return d2Fail(Quorum.EXIT_FORMAT, "checkpoint.json tree_size and leaf_index must be integers");
        }
        BigInteger treeSizeJson = tsNode.bigIntegerValue();
        BigInteger leafIndexJson = liNode.bigIntegerValue();

        // root.bin + checkpoint.note
        byte[] rootBin;
        try {
            rootBin = Files.readAllBytes(bdir.resolve("root.bin"));
        } catch (IOException e) {
            return d2Fail(Quorum.EXIT_READ, "root.bin not readable: " + e.getMessage());
        }
        if (rootBin.length != 32) {
            return d2Fail(Quorum.EXIT_FORMAT, "root.bin must be exactly 32 bytes");
        }
        String noteText;
        try {
            noteText = Files.readString(bdir.resolve("checkpoint.note"), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return d2Fail(Quorum.EXIT_READ, "checkpoint.note not readable: " + e.getMessage());
        }

        Parser.CheckpointNote note;
        try {
            note = Parser.parseNoteD2(noteText);
        } catch (Exception e) {
            return d2Fail(Quorum.EXIT_FORMAT, e.getMessage());
        }

        if (note.isLegacy) {
            return d2Fail(Quorum.EXIT_QUORUM,
                "legacy origin " + note.origin + " is not witnessed (D2 not applicable)");
        }

        PolicySources sources = PolicySources.build(policyFile, witnessKeysDir, null);

        try {
            Quorum.verifyRootAgainstJson(note, rootBin, treeSizeJson);
        } catch (Exception e) {
            return d2Fail(Quorum.EXIT_CRYPTO, e.getMessage());
        }
        try {
            Quorum.validateLeafIndex(leafIndexJson, treeSizeJson);
        } catch (Exception e) {
            return d2Fail(Quorum.EXIT_FORMAT, e.getMessage());
        }

        Bundle.BundleCheckOutcome bundleOut = Bundle.verifyBundleArtifacts(
            bdir, leafIndexJson, treeSizeJson, note.root, sources.trustedReceiptKeys);
        if (bundleOut.error() != null) {
            return d2Fail(bundleOut.exitCode(), bundleOut.error());
        }
        Bundle.BundleVerification bundleRes = bundleOut.result();

        String[] lines = Parser.splitNoteLines(noteText);
        String[] sigLines = lines.length > 3 ? Arrays.copyOfRange(lines, 3, lines.length) : new String[0];
        try {
            Parser.processSignatures(note, sigLines, sources.policy);
        } catch (Exception e) {
            return d2Fail(Quorum.classifyError(e.getMessage()), e.getMessage());
        }

        Quorum.VerdictOutput verdict = Quorum.verify(
            note, sources.policy, note.logSignatureVerified, sources.keysProvided, allowUnverified);
        Quorum.VerdictOutput merged = new Quorum.VerdictOutput(
            verdict.ok(), verdict.status(), verdict.exit_code(), verdict.origin(), verdict.tree_size(),
            verdict.root(), verdict.cosignatures(), verdict.verified(), verdict.legacy(), verdict.log_verified(),
            bundleRes.merkleVerified(), bundleRes.receiptVerified(), bundleRes.tsaStatus(), verdict.message());

        ObjectNode result = MAPPER.createObjectNode();
        result.put("ok", merged.ok());
        result.put("status", merged.status());
        result.put("exit_code", merged.exit_code());
        result.put("message", merged.message());
        result.set("details", MAPPER.valueToTree(merged));
        return result;
    }

    // ------------------------------------------------------------------
    // verify_evidence_pack
    // ------------------------------------------------------------------

    /**
     * Verify an Auditor Evidence Pack with its Ed25519 retention seal.
     * Fail-closed: without trusted keys the pack cannot be authenticated and
     * the result is FAIL/UNVERIFIED with a non-zero exit code, never
     * ok=true / 0.
     */
    public static ObjectNode runVerifyEvidencePack(JsonNode args) throws ToolParamException {
        String packDir = requiredString(args, "pack_dir", "verify_evidence_pack requires pack_dir (string)");
        String policyFile = optionalString(args, "policy_file", "verify_evidence_pack");
        String trustKeysDir = optionalString(args, "trust_keys_dir", "verify_evidence_pack");
        boolean allowUnverified = boolFlag(args, "allow_unverified");

        Path packPath = Path.of(packDir);
        Path manifestPath;
        if (Files.isDirectory(packPath)) {
            manifestPath = null;
            for (String name : new String[]{"manifest.json", "evidence-pack.json"}) {
                Path candidate = packPath.resolve(name);
                if (Files.isRegularFile(candidate)) {
                    manifestPath = candidate;
                    break;
                }
            }
            if (manifestPath == null) {
                return evFail(Quorum.EXIT_READ, "manifest.json not found in evidence pack directory");
            }
        } else if (Files.isRegularFile(packPath)) {
            manifestPath = packPath;
        } else {
            return evFail(Quorum.EXIT_READ, "evidence pack not readable: " + packDir);
        }

        byte[] raw;
        try {
            raw = Files.readAllBytes(manifestPath);
        } catch (IOException e) {
            return evFail(Quorum.EXIT_READ, "read manifest: " + e.getMessage());
        }

        EvidencePack.ParsedDocument pd;
        try {
            pd = EvidencePack.parseDocument(raw);
        } catch (Exception e) {
            return evFail(Quorum.EXIT_FORMAT, e.getMessage());
        }

        // A separate retentionSeal.json in the pack directory takes priority.
        JsonNode seal = pd.seal();
        if (Files.isDirectory(packPath)) {
            Path sealPath = packPath.resolve("retentionSeal.json");
            if (Files.isRegularFile(sealPath)) {
                try {
                    JsonNode fileSeal = MAPPER.readTree(Files.readString(sealPath, StandardCharsets.UTF_8));
                    if (fileSeal != null && fileSeal.isObject()) {
                        seal = fileSeal;
                    }
                } catch (JsonProcessingException e) {
                    return evFail(Quorum.EXIT_FORMAT, "invalid retentionSeal.json: " + e.getMessage());
                } catch (IOException e) {
                    return evFail(Quorum.EXIT_READ, "read retentionSeal.json: " + e.getMessage());
                }
            }
        }

        PolicySources sources = PolicySources.build(policyFile, null, trustKeysDir);

        EvidencePack.Verdict verdict = EvidencePack.verifyEvidencePackStrict(
            pd.manifest(), seal, pd.manifestCanon(), sources.trustedReceiptKeys, allowUnverified);

        ObjectNode result = MAPPER.createObjectNode();
        result.put("ok", verdict.ok());
        result.put("status", verdict.status());
        result.put("exit_code", verdict.exitCode());
        result.put("message", evMessage(verdict));
        result.set("details", MAPPER.valueToTree(verdict));
        return result;
    }

    // ------------------------------------------------------------------
    // explain_verdict
    // ------------------------------------------------------------------

    /** Translate an exit code or status into human-readable language. */
    public static String explainVerdict(JsonNode args) throws ToolParamException {
        String status = null;
        JsonNode statusNode = args.get("status");
        if (statusNode != null && !statusNode.isNull()) {
            if (!statusNode.isTextual()) {
                throw new ToolParamException("explain_verdict: status must be a string");
            }
            status = statusNode.asText();
        }

        Integer exitCode = null;
        JsonNode codeNode = args.get("exit_code");
        if (codeNode != null && !codeNode.isNull()) {
            if (!codeNode.isIntegralNumber() || !codeNode.canConvertToInt()) {
                throw new ToolParamException("explain_verdict: exit_code must be an integer");
            }
            exitCode = codeNode.asInt();
        }

        if (status == null && exitCode == null) {
            throw new ToolParamException("explain_verdict requires exit_code or status");
        }

        if (status != null && !status.isEmpty()) {
            switch (status) {
                case "OK" -> {
                    return "OK: verification succeeded. The D2/C2SP checkpoint is signed and verified against trusted keys.";
                }
                case "UNVERIFIED" -> {
                    return "UNVERIFIED: no trusted keys available, or --allow-unverified was used without full verification. Never treated as OK/0 without trusted keys.";
                }
                case "FAIL" -> {
                    String code = exitCode != null ? exitCode.toString() : "unknown";
                    return "FAIL: verification failed (exit code " + code + "). See error details.";
                }
                case "WARNING" -> {
                    return "WARNING: legacy status, replaced by UNVERIFIED in the current version.";
                }
                default -> {
                    return "Unknown status: " + status;
                }
            }
        }

        if (exitCode == null) {
            return "Unknown status: (empty)";
        }
        switch (exitCode) {
            case Quorum.EXIT_OK:
                return "OK (0): verification succeeded; the checkpoint is valid and signed.";
            case Quorum.EXIT_USAGE:
                return "Usage error (2): invalid command line arguments.";
            case Quorum.EXIT_READ:
                return "Read error (3): a bundle file or directory could not be read.";
            case Quorum.EXIT_FORMAT:
                return "Format error (4): checkpoint.note, checkpoint.json, root.bin, or non-canonical base64.";
            case Quorum.EXIT_CRYPTO:
                return "Cryptographic/integrity error (10): invalid log signature, root mismatch, or invalid retention seal.";
            case Quorum.EXIT_QUORUM:
                return "Insufficient quorum / missing trust keys (17): fewer than 2 verified cosignatures, same operator, fail-open with provided keys, or no trusted keys (legacy). Never OK/0 without trusted keys.";
            case Quorum.EXIT_POLICY:
                return "Policy violation (18): LogVkey declared but log signature missing; retention seal not trusted by policy.";
            default:
                return "Unknown exit code: " + exitCode;
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static ObjectNode d2Fail(int exitCode, String message) {
        ObjectNode details = MAPPER.createObjectNode();
        details.put("ok", false);
        details.put("status", "FAIL");
        details.put("exit_code", exitCode);
        details.put("cosignatures", 0);
        details.put("verified", 0);
        details.put("message", message);

        ObjectNode result = MAPPER.createObjectNode();
        result.put("ok", false);
        result.put("status", "FAIL");
        result.put("exit_code", exitCode);
        result.put("message", message);
        result.set("details", details);
        return result;
    }

    private static ObjectNode evFail(int exitCode, String... errors) {
        String message = String.join("; ", errors);
        ArrayNode errorArray = MAPPER.createArrayNode();
        for (String err : errors) errorArray.add(err);

        ObjectNode details = MAPPER.createObjectNode();
        details.put("ok", false);
        details.put("status", "FAIL");
        details.put("exit_code", exitCode);
        details.put("systemId", "");
        details.put("systemVersion", "");
        details.put("retentionClass", "");
        details.put("complianceCount", 0);
        details.put("envelopeCount", 0);
        details.put("testReportCount", 0);
        details.put("outOfEnvelopeCount", 0);
        details.put("retentionSealReceiptId", "");
        details.set("warnings", MAPPER.createArrayNode());
        details.set("errors", errorArray);

        ObjectNode result = MAPPER.createObjectNode();
        result.put("ok", false);
        result.put("status", "FAIL");
        result.put("exit_code", exitCode);
        result.put("message", message);
        result.set("details", details);
        return result;
    }

    private static String evMessage(EvidencePack.Verdict verdict) {
        if (verdict.ok()) {
            return "OK: evidence pack verified (" + verdict.systemId() + "@" + verdict.systemVersion() + ")";
        }
        String joined;
        if (verdict.errors() == null || verdict.errors().isEmpty()) {
            joined = "verification failed";
        } else {
            joined = String.join("; ", verdict.errors());
        }
        return "UNVERIFIED".equals(verdict.status()) ? joined : "FAIL: " + joined;
    }

    private static String requiredString(JsonNode args, String name, String errorMessage) throws ToolParamException {
        JsonNode node = args.get(name);
        if (node == null || node.isNull()) {
            throw new ToolParamException(errorMessage);
        }
        if (!node.isTextual() || node.asText().isEmpty()) {
            throw new ToolParamException(errorMessage);
        }
        return node.asText();
    }

    private static String optionalString(JsonNode args, String name, String tool) throws ToolParamException {
        JsonNode node = args.get(name);
        if (node == null || node.isNull()) return null;
        if (!node.isTextual()) {
            throw new ToolParamException(tool + ": " + name + " must be a string");
        }
        return node.asText();
    }

    /** Coerce a boolean flag; non-boolean values are falsy (never throws). */
    private static boolean boolFlag(JsonNode args, String name) {
        JsonNode node = args.get(name);
        return node != null && node.isBoolean() && node.asBoolean();
    }
}
