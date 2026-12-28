// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.jsonetech.d2note.Crypto;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tool-level tests for the MCP server: the 5 mandatory negative vectors,
 * the OK cases, explain_verdict, the fail-closed trust rules, the startup
 * flag parsing, and the trust-anchor merge. Real Ed25519 signatures are
 * generated with BouncyCastle (see {@link Fixtures}).
 */
class McpServerToolsTest {
    @TempDir
    Path tmp;

    @BeforeEach
    @AfterEach
    void cleanServerConfig() {
        // Every test starts from a server with no trust anchors configured.
        ServerConfig.reset();
    }

    // ------------------------------------------------------------------
    // verify_d2 — mandatory negative vectors + OK case
    // ------------------------------------------------------------------

    @Test
    void verifyD2_noTrustedKeys_failsExit17() throws Exception {
        // Vector 1: no trusted keys + note with cosignatures -> exit 17 (never 0).
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.zeroSigNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args("bundle_dir", bundle.toString()));
        assertEquals(17, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
        assertEquals("FAIL", result.get("status").asText());
    }

    @Test
    void verifyD2_allowUnverifiedWithoutKeys_unverifiedExit17() throws Exception {
        // Vector 2: allow_unverified without trusted keys -> UNVERIFIED, exit 17.
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.zeroSigNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args(
            "bundle_dir", bundle.toString(), "allow_unverified", true));
        assertEquals(17, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
        assertEquals("UNVERIFIED", result.get("status").asText());
    }

    @Test
    void verifyD2_policyLogvkeyWithoutLogSignature_exit18() throws Exception {
        // Vector 3: policy declares LogVkey for origin but the note lacks the
        // log signature -> exit 18 (policy violation).
        String logKeyId = Crypto.bytesToHex(Crypto.deriveKeyId(
            "custom-log/v1", Crypto.PAYLOAD_TYPE_LOG, Fixtures.PUB_W1));
        Path policyFile = tmp.resolve("policy.json");
        Files.writeString(policyFile, """
            {
              "logs": [
                {"origin": "custom-log/v1", "key_id": "%s", "public_key": "%s"}
              ]
            }
            """.formatted(logKeyId, Fixtures.PUB_W1_HEX), StandardCharsets.UTF_8);
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.zeroSigNote("custom-log/v1"));
        JsonNode result = Tools.runVerifyD2(Fixtures.args(
            "bundle_dir", bundle.toString(), "policy_file", policyFile.toString()));
        assertEquals(18, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void verifyD2_okWithWitnessKeys_exit0() throws Exception {
        // Vector 6 (OK case): real cosignatures + matching witness keys -> 0.
        Path keysDir = Fixtures.writeKeysDir(tmp.resolve("keys"),
            Map.of("w1", Fixtures.PUB_W1_HEX, "w2", Fixtures.PUB_W2_HEX));
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.validNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args(
            "bundle_dir", bundle.toString(),
            "witness_keys_dir", keysDir.toString(),
            "allow_unverified", false));
        assertEquals(0, result.get("exit_code").asInt());
        assertTrue(result.get("ok").asBoolean());
        assertEquals("OK", result.get("status").asText());
    }

    @Test
    void verifyD2_okWithPolicyWitnesses_exit0() throws Exception {
        // Per-call policy file with matching witnesses also reaches OK/0.
        Path policyFile = tmp.resolve("policy.json");
        Files.writeString(policyFile, """
            {
              "witnesses": [
                {"name": "w1", "operator": "org-a", "vkey": "%s"},
                {"name": "w2", "operator": "org-b", "vkey": "%s"}
              ]
            }
            """.formatted(Fixtures.PUB_W1_HEX, Fixtures.PUB_W2_HEX), StandardCharsets.UTF_8);
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.validNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args(
            "bundle_dir", bundle.toString(), "policy_file", policyFile.toString()));
        assertEquals(0, result.get("exit_code").asInt());
        assertTrue(result.get("ok").asBoolean());
        assertEquals("OK", result.get("status").asText());
        assertEquals(2, result.get("details").get("verified").asInt());
    }

    @Test
    void verifyD2_keysProvidedButNoneVerified_failOpenGuard() throws Exception {
        // Vector 8 (security fix A3): keys provided but no cosignature
        // verifies -> FAIL 17, even with allow_unverified=true.
        Path keysDir = Fixtures.writeKeysDir(tmp.resolve("keys"),
            Map.of("w1", Fixtures.PUB_W1_HEX, "w2", Fixtures.PUB_W2_HEX));
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.tamperedSigNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args(
            "bundle_dir", bundle.toString(),
            "witness_keys_dir", keysDir.toString(),
            "allow_unverified", true));
        assertEquals(17, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
        assertEquals("FAIL", result.get("status").asText());
    }

    @Test
    void verifyD2_serverReceiptKeysDoNotBypassWitnessQuorum() throws Exception {
        // Server --trusted-key anchors are receipt keys, not cosignature
        // witnesses: they alone can never make verify_d2 return OK/0.
        ServerConfig.trustedKeys().add(Fixtures.PUB_W1);
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.validNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args("bundle_dir", bundle.toString()));
        assertEquals(17, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void verifyD2_invalidPolicyFileIgnored_failClosed() throws Exception {
        // An invalid per-call policy file is ignored and the fail-closed
        // verdict is preserved.
        Path policyFile = tmp.resolve("policy.json");
        Files.writeString(policyFile, "this is not json", StandardCharsets.UTF_8);
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.zeroSigNote(Fixtures.ORIGIN));
        JsonNode result = Tools.runVerifyD2(Fixtures.args(
            "bundle_dir", bundle.toString(), "policy_file", policyFile.toString()));
        assertEquals(17, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void verifyD2_legacyOrigin_exit17() throws Exception {
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.zeroSigNote("nexus-zt.tlog/v1/legacy"));
        JsonNode result = Tools.runVerifyD2(Fixtures.args("bundle_dir", bundle.toString()));
        assertEquals(17, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void verifyD2_missingBundleDir_rejected() {
        assertThrows(Tools.ToolParamException.class, () -> Tools.runVerifyD2(Fixtures.MAPPER.createObjectNode()));
    }

    @Test
    void verifyD2_unreadableBundle_exit3() throws Exception {
        JsonNode result = Tools.runVerifyD2(Fixtures.args("bundle_dir", tmp.resolve("does-not-exist").toString()));
        assertEquals(3, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    // ------------------------------------------------------------------
    // verify_evidence_pack — mandatory negative vectors + OK cases
    // ------------------------------------------------------------------

    @Test
    void evidencePack_fabricatedSeal_neverOk() throws Exception {
        // Vector 4: fabricated evidence pack (no real signatures) -> exit 10
        // or 18, never 0.
        Path pack = tmp.resolve("pack_fabricated");
        Fixtures.makePack(pack, Fixtures.validManifest(), null);
        com.fasterxml.jackson.databind.node.ObjectNode fabricated = Fixtures.MAPPER.createObjectNode();
        fabricated.put("alg", "Ed25519");
        fabricated.put("kid", "0000000000000000");
        fabricated.put("payloadSha256", "00".repeat(32));
        fabricated.put("publicKeyHex", Fixtures.PUB_W1_HEX);
        fabricated.put("signatureHex", "00".repeat(64));
        Files.writeString(pack.resolve("retentionSeal.json"), Fixtures.MAPPER.writeValueAsString(fabricated));

        Path keysDir = Fixtures.writeKeysDir(tmp.resolve("keys"), Map.of("w1", Fixtures.PUB_W1_HEX));
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args(
            "pack_dir", pack.toString(),
            "trust_keys_dir", keysDir.toString(),
            "allow_unverified", false));
        assertTrue(result.get("exit_code").asInt() == 10 || result.get("exit_code").asInt() == 18,
            "exit_code must be 10 or 18, got " + result.get("exit_code").asInt());
        assertNotEquals(0, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void evidencePack_tamperedManifest_exit10() throws Exception {
        // Vector 5: one byte of the sealed manifest modified after sealing -> 10.
        Path pack = tmp.resolve("pack_tampered");
        byte[] canon = Fixtures.makePack(pack, Fixtures.validManifest(), null);
        Fixtures.writeObjectSeal(pack, Fixtures.sealFor(canon, Fixtures.PRIV_W1));

        byte[] tampered = canon.clone();
        String asText = new String(tampered, StandardCharsets.UTF_8);
        int idx = asText.indexOf("art.9");
        assertTrue(idx >= 0, "fixture manifest must contain \"art.9\"");
        tampered[idx + 4] = (byte) '8'; // "art.9" -> "art.8": one byte changed
        Files.write(pack.resolve("manifest.json"), tampered);

        Path keysDir = Fixtures.writeKeysDir(tmp.resolve("keys"), Map.of("w1", Fixtures.PUB_W1_HEX));
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args(
            "pack_dir", pack.toString(),
            "trust_keys_dir", keysDir.toString(),
            "allow_unverified", false));
        assertEquals(10, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void evidencePack_withoutTrustKeys_exit18() throws Exception {
        // Fail-closed: seal present but no trust keys anywhere -> exit 18.
        Path pack = tmp.resolve("pack_no_keys");
        byte[] canon = Fixtures.makePack(pack, Fixtures.validManifest(), null);
        Fixtures.writeObjectSeal(pack, Fixtures.sealFor(canon, Fixtures.PRIV_W1));
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args(
            "pack_dir", pack.toString(), "allow_unverified", false));
        assertEquals(18, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void evidencePack_allowUnverifiedWithoutKeys_unverified() throws Exception {
        // allow_unverified without trust keys -> UNVERIFIED, never OK/0.
        Path pack = tmp.resolve("pack_allow_unverified");
        Fixtures.makePack(pack, Fixtures.validManifest(), null);
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args(
            "pack_dir", pack.toString(), "allow_unverified", true));
        assertEquals("UNVERIFIED", result.get("status").asText());
        assertEquals(18, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    @Test
    void evidencePack_validSeal_okExit0() throws Exception {
        // OK case: real retention seal + matching trust keys dir -> exit 0.
        Path pack = tmp.resolve("pack_ok");
        byte[] canon = Fixtures.makePack(pack, Fixtures.validManifest(), null);
        Fixtures.writeObjectSeal(pack, Fixtures.sealFor(canon, Fixtures.PRIV_W1));
        Path keysDir = Fixtures.writeKeysDir(tmp.resolve("keys"), Map.of("w1", Fixtures.PUB_W1_HEX));
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args(
            "pack_dir", pack.toString(),
            "trust_keys_dir", keysDir.toString(),
            "allow_unverified", false));
        assertEquals(0, result.get("exit_code").asInt());
        assertTrue(result.get("ok").asBoolean());
        assertEquals("OK", result.get("status").asText());
    }

    @Test
    void evidencePack_okWithServerTrustedKeys() throws Exception {
        // Server-side --trusted-key anchors authenticate the seal without any
        // per-call trust source.
        Path pack = tmp.resolve("pack_server_keys");
        byte[] canon = Fixtures.makePack(pack, Fixtures.validManifest(), null);
        Fixtures.writeObjectSeal(pack, Fixtures.sealFor(canon, Fixtures.PRIV_W1));
        ServerConfig.trustedKeys().add(Fixtures.PUB_W1);
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args("pack_dir", pack.toString()));
        assertEquals(0, result.get("exit_code").asInt());
        assertTrue(result.get("ok").asBoolean());
    }

    @Test
    void evidencePack_missingPackDir_rejected() {
        assertThrows(Tools.ToolParamException.class,
            () -> Tools.runVerifyEvidencePack(Fixtures.MAPPER.createObjectNode()));
    }

    @Test
    void evidencePack_missingManifest_exit3() throws Exception {
        Path empty = tmp.resolve("empty_pack");
        Files.createDirectories(empty);
        JsonNode result = Tools.runVerifyEvidencePack(Fixtures.args("pack_dir", empty.toString()));
        assertEquals(3, result.get("exit_code").asInt());
        assertFalse(result.get("ok").asBoolean());
    }

    // ------------------------------------------------------------------
    // explain_verdict (vector 7)
    // ------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(ints = {0, 10, 17, 18})
    void explainVerdict_exitCodes(int code) throws Exception {
        String text = Tools.explainVerdict(Fixtures.args("exit_code", code));
        assertNotNull(text);
        assertTrue(text.contains(String.valueOf(code)), "explanation must mention the code: " + text);
    }

    @Test
    void explainVerdict_statusUnverified() throws Exception {
        String text = Tools.explainVerdict(Fixtures.args("status", "UNVERIFIED"));
        assertTrue(text.contains("UNVERIFIED"));
    }

    @Test
    void explainVerdict_statusOk() throws Exception {
        String text = Tools.explainVerdict(Fixtures.args("status", "OK"));
        assertTrue(text.contains("OK"));
    }

    @Test
    void explainVerdict_missingInput_rejected() {
        assertThrows(Tools.ToolParamException.class,
            () -> Tools.explainVerdict(Fixtures.MAPPER.createObjectNode()));
    }

    // ------------------------------------------------------------------
    // Startup flags (--trusted-key / --trusted-policy / --parse-only)
    // ------------------------------------------------------------------

    @Test
    void parseServerFlags_roundtrip() {
        ServerFlags.ParsedFlags flags = ServerFlags.parseServerArgs(new String[]{
            "--trusted-key", Fixtures.PUB_W1_HEX,
            "--trusted-key=" + Fixtures.PUB_W2_HEX,
            "--parse-only"
        });
        assertEquals(2, flags.trustedKeys.size());
        assertArrayEquals(Fixtures.PUB_W1, flags.trustedKeys.get(0));
        assertArrayEquals(Fixtures.PUB_W2, flags.trustedKeys.get(1));
        assertTrue(flags.parseOnly);
        assertNull(flags.trustedPolicyPath);
    }

    @Test
    void parseServerFlags_rejectsInvalidKey() {
        assertThrows(IllegalArgumentException.class,
            () -> ServerFlags.parseServerArgs(new String[]{"--trusted-key", "zzzz"}));
        assertThrows(IllegalArgumentException.class,
            () -> ServerFlags.parseServerArgs(new String[]{"--trusted-key", "00".repeat(32)}));
        assertThrows(IllegalArgumentException.class,
            () -> ServerFlags.parseServerArgs(new String[]{"--trusted-key"}));
    }

    @Test
    void parseServerFlags_rejectsUnknownFlag() {
        assertThrows(IllegalArgumentException.class,
            () -> ServerFlags.parseServerArgs(new String[]{"--nope"}));
    }

    @Test
    void trustedPolicyFlag_loadsPolicy() throws Exception {
        Path policyFile = tmp.resolve("policy.json");
        Files.writeString(policyFile,
            "{\"receipt_keys\": [\"" + Fixtures.PUB_W1_HEX + "\"]}", StandardCharsets.UTF_8);
        ServerFlags.ParsedFlags flags = ServerFlags.parseServerArgs(
            new String[]{"--trusted-policy", policyFile.toString()});
        com.jsonetech.d2note.Policy trustedPolicy = com.jsonetech.d2note.Policy.load(java.nio.file.Path.of(flags.trustedPolicyPath));
        ServerConfig.apply(flags.trustedKeys, trustedPolicy, flags.trustedPolicyPath);
        PolicySources sources = PolicySources.build(null, null, null);
        assertTrue(sources.keysProvided);
        boolean found = false;
        for (byte[] k : sources.trustedReceiptKeys) {
            if (java.util.Arrays.equals(k, Fixtures.PUB_W1)) found = true;
        }
        assertTrue(found, "server trusted policy key must be among trusted receipt keys");
    }

    @Test
    void buildPolicySources_manualWitnessMergePreservesReceiptKeys() throws Exception {
        // Regression: witness-dir merge must not drop server receipt anchors
        // (Policy.mergeWitnessKeys would silently discard receiptKeys).
        ServerConfig.trustedKeys().add(Fixtures.PUB_W1);
        Path keysDir = Fixtures.writeKeysDir(tmp.resolve("keys"), Map.of("w2", Fixtures.PUB_W2_HEX));
        PolicySources sources = PolicySources.build(null, keysDir.toString(), null);
        assertEquals(1, sources.policy.witnesses.size(), "w2 must be merged as a witness");
        boolean w1Receipt = false;
        for (byte[] k : sources.trustedReceiptKeys) {
            if (java.util.Arrays.equals(k, Fixtures.PUB_W1)) w1Receipt = true;
        }
        assertTrue(w1Receipt, "server receipt key must survive the witness-dir merge");
        assertTrue(sources.keysProvided);
    }

    // ------------------------------------------------------------------
    // Program --parse-only / --help smoke (no stdin involved)
    // ------------------------------------------------------------------

    @Test
    void program_parseOnly_exits0() {
        ServerConfig.reset();
        int rc = Program.run(new String[]{"--parse-only"});
        assertEquals(0, rc);
    }

    @Test
    void program_invalidFlag_exits2() {
        int rc = Program.run(new String[]{"--nope"});
        assertEquals(2, rc);
    }

    @Test
    void program_help_exits0() {
        assertEquals(0, Program.run(new String[]{"--help"}));
    }
}
