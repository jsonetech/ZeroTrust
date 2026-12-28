package com.jsonetech.d2note;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

import static org.junit.jupiter.api.Assertions.*;

class D2NoteTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static JsonNode loadManifest() throws Exception {
        Path p = Path.of("..", "testdata", "vectors", "manifest.json");
        return MAPPER.readTree(Files.readString(p, StandardCharsets.UTF_8));
    }

    @Test
    void keyIdAndBase64C2SPMatch() throws Exception {
        JsonNode keys = loadManifest().get("keys");
        byte[] mlPub = Crypto.decodeWitnessPublicKey(keys.get("witness_ml_pub_hex").asText());
        assertEquals(1312, mlPub.length);
        assertEquals(
            keys.get("witness_ml_key_id_hex").asText(),
            Crypto.bytesToHex(Crypto.deriveKeyId("w-mldsa", (byte) 0x06, mlPub))
        );

        byte[] ed2Hex = Crypto.decodeWitnessPublicKey(keys.get("witness_ed2_pub_hex").asText());
        byte[] ed2B64 = Crypto.decodeWitnessPublicKey(keys.get("witness_ed2_pub_b64").asText());
        assertArrayEquals(ed2Hex, ed2B64);
    }

    static Stream<JsonNode> vectorCases() throws Exception {
        return StreamSupport.stream(loadManifest().get("cases").spliterator(), false);
    }

    @ParameterizedTest
    @MethodSource("vectorCases")
    void sharedVector(JsonNode tc) throws Exception {
        String id = tc.get("id").asText();
        String noteText = tc.get("note_text").asText();
        boolean keysProvided = tc.get("keys_provided").asBoolean();
        boolean expectOk = tc.get("expect_ok").asBoolean();
        String expectStatus = tc.get("expect_status").asText();
        int expectExit = tc.get("expect_exit").asInt();

        Policy policy = (tc.has("policy") && !tc.get("policy").isNull())
            ? Policy.parseJson(tc.get("policy").toString())
            : null;

        try {
            Parser.CheckpointNote note = Parser.parseNoteD2(noteText);
            if (note.isLegacy) {
                assertFalse(expectOk, id);
                assertEquals(expectExit, Quorum.EXIT_QUORUM, id);
                return;
            }
            String[] lines = Parser.splitNoteLines(noteText);
            String[] sigLines = lines.length > 3 ? Arrays.copyOfRange(lines, 3, lines.length) : new String[0];
            Parser.processSignatures(note, sigLines, policy);
            boolean allowUnverified = tc.has("allow_unverified") && tc.get("allow_unverified").asBoolean(false);
            Quorum.VerdictOutput verdict = Quorum.verify(note, policy, note.logSignatureVerified, keysProvided, allowUnverified);
            assertEquals(expectOk, verdict.ok(), id);
            assertEquals(expectStatus, verdict.status(), id);
            assertEquals(expectExit, verdict.exit_code(), id);
        } catch (Exception e) {
            assertFalse(expectOk, id + ": unexpected exception " + e.getMessage());
            assertEquals("FAIL", expectStatus, id);
            assertEquals(expectExit, Quorum.classifyError(e.getMessage()), id);
        }
    }
}
