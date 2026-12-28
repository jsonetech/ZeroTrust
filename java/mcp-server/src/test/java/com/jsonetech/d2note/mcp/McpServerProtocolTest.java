// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/** JSON-RPC 2.0 protocol layer tests: initialize, ping, tools/list, errors, and the full tools/call path. */
class McpServerProtocolTest {
    @TempDir
    Path tmp;

    @BeforeEach
    @AfterEach
    void cleanServerConfig() {
        ServerConfig.reset();
    }

    private static JsonNode rpc(String line) throws Exception {
        return Fixtures.MAPPER.readTree(JsonRpc.handleRequest(line));
    }

    /** Build a well-formed tools/call request line. */
    private static String toolsCall(int id, String name, String argumentsJson) throws Exception {
        JsonNode arguments = Fixtures.MAPPER.readTree(argumentsJson);
        ObjectNode params = Fixtures.MAPPER.createObjectNode();
        params.put("name", name);
        params.set("arguments", arguments);
        ObjectNode req = Fixtures.MAPPER.createObjectNode();
        req.put("jsonrpc", "2.0");
        req.put("id", id);
        req.put("method", "tools/call");
        req.set("params", params);
        return Fixtures.MAPPER.writeValueAsString(req);
    }

    @Test
    void protocol_initialize() throws Exception {
        JsonNode resp = rpc("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}");
        assertEquals(1, resp.get("id").asInt());
        assertEquals("2024-11-05", resp.get("result").get("protocolVersion").asText());
        assertTrue(resp.get("result").get("capabilities").get("tools").isObject());
        assertEquals("zerotrust-d2-mcp", resp.get("result").get("serverInfo").get("name").asText());
        assertEquals("0.1.0", resp.get("result").get("serverInfo").get("version").asText());
    }

    @Test
    void protocol_initializedNotification_noResponse() {
        assertNull(JsonRpc.handleRequest("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"));
        assertNull(JsonRpc.handleRequest("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\"}"));
    }

    @Test
    void protocol_ping() throws Exception {
        JsonNode resp = rpc("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}");
        assertTrue(resp.get("result").isObject());
        assertEquals(0, resp.get("result").size());
    }

    @Test
    void protocol_toolsList() throws Exception {
        JsonNode resp = rpc("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}");
        JsonNode tools = resp.get("result").get("tools");
        assertEquals(3, tools.size());
        assertEquals("verify_d2", tools.get(0).get("name").asText());
        assertEquals("verify_evidence_pack", tools.get(1).get("name").asText());
        assertEquals("explain_verdict", tools.get(2).get("name").asText());
        for (JsonNode tool : tools) {
            assertEquals("object", tool.get("inputSchema").get("type").asText());
            assertFalse(tool.get("description").asText().isEmpty());
        }
        // Required parameters are declared in the schemas.
        assertEquals("bundle_dir",
            tools.get(0).get("inputSchema").get("required").get(0).asText());
        assertEquals("pack_dir",
            tools.get(1).get("inputSchema").get("required").get(0).asText());
    }

    @Test
    void protocol_unknownMethod() throws Exception {
        JsonNode resp = rpc("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"no/such/method\"}");
        assertEquals(-32601, resp.get("error").get("code").asInt());
    }

    @Test
    void protocol_invalidJson() throws Exception {
        JsonNode resp = rpc("this is not json");
        assertEquals(-32700, resp.get("error").get("code").asInt());
        assertTrue(resp.get("id").isNull());
    }

    @Test
    void protocol_invalidRequest() throws Exception {
        // missing "jsonrpc" member
        JsonNode resp = rpc("{\"id\":5,\"method\":\"initialize\"}");
        assertEquals(-32600, resp.get("error").get("code").asInt());
        // non-object request
        resp = rpc("[1,2,3]");
        assertEquals(-32600, resp.get("error").get("code").asInt());
    }

    @Test
    void protocol_notificationWithoutId_silenced() {
        // A message without "id" is a notification: no response even if the
        // method is unknown.
        assertNull(JsonRpc.handleRequest("{\"jsonrpc\":\"2.0\",\"method\":\"no/such/method\"}"));
    }

    @Test
    void protocol_toolsCall_verifyD2_failClosed() throws Exception {
        // Full JSON-RPC path (vector 9): without trusted keys the tool
        // returns exit 17.
        Path bundle = Fixtures.makeBundle(tmp.resolve("bundle"), Fixtures.zeroSigNote(Fixtures.ORIGIN));
        JsonNode resp = rpc(toolsCall(6, "verify_d2",
            "{\"bundle_dir\":" + Fixtures.MAPPER.writeValueAsString(bundle.toString()) + "}"));
        assertEquals(6, resp.get("id").asInt());
        assertFalse(resp.get("result").get("isError").asBoolean());
        JsonNode content = resp.get("result").get("content").get(0);
        assertEquals("text", content.get("type").asText());
        JsonNode payload = Fixtures.MAPPER.readTree(content.get("text").asText());
        assertFalse(payload.get("ok").asBoolean());
        assertEquals(17, payload.get("exit_code").asInt());
    }

    @Test
    void protocol_toolsCall_verifyEvidencePack_failClosed() throws Exception {
        // Fabricated pack over full JSON-RPC without trusted keys: exit 18,
        // never OK/0.
        Path pack = tmp.resolve("pack_rpc");
        Fixtures.makePack(pack, Fixtures.validManifest(), null);
        JsonNode resp = rpc(toolsCall(10, "verify_evidence_pack",
            "{\"pack_dir\":" + Fixtures.MAPPER.writeValueAsString(pack.toString()) + "}"));
        assertFalse(resp.get("result").get("isError").asBoolean());
        JsonNode payload = Fixtures.MAPPER.readTree(
            resp.get("result").get("content").get(0).get("text").asText());
        assertEquals(18, payload.get("exit_code").asInt());
        assertFalse(payload.get("ok").asBoolean());
    }

    @Test
    void protocol_toolsCall_unknownTool() throws Exception {
        JsonNode resp = rpc(toolsCall(7, "nope", "{}"));
        assertEquals(-32601, resp.get("error").get("code").asInt());
    }

    @Test
    void protocol_toolsCall_missingRequiredParam_isError() throws Exception {
        JsonNode resp = rpc(toolsCall(8, "verify_d2", "{}"));
        assertTrue(resp.get("result").get("isError").asBoolean());
        assertTrue(resp.get("result").get("content").get(0).get("text").asText()
            .contains("bundle_dir"));
    }

    @Test
    void protocol_toolsCall_explainVerdict() throws Exception {
        JsonNode resp = rpc(toolsCall(9, "explain_verdict", "{\"exit_code\":17}"));
        assertFalse(resp.get("result").get("isError").asBoolean());
        String text = resp.get("result").get("content").get(0).get("text").asText();
        assertTrue(text.contains("17"), "explanation must mention 17: " + text);
        // explain_verdict returns plain text, not JSON.
        assertThrows(Exception.class, () -> Fixtures.MAPPER.readTree(text));
    }

    @Test
    void serve_endToEnd() throws Exception {
        BufferedReader in = new BufferedReader(new StringReader(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"
                + "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
                + "\n"
                + "bad json\n"));
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bos, true, StandardCharsets.UTF_8);
        JsonRpc.serve(in, out);
        String[] lines = bos.toString(StandardCharsets.UTF_8).split("\\R");
        // ping result + parse error; the notification is silenced.
        assertEquals(2, lines.length);
        JsonNode first = Fixtures.MAPPER.readTree(lines[0]);
        assertTrue(first.get("result").isObject());
        JsonNode second = Fixtures.MAPPER.readTree(lines[1]);
        assertEquals(-32700, second.get("error").get("code").asInt());
    }

    @Test
    void serve_noBom_utf8Output() throws Exception {
        BufferedReader in = new BufferedReader(new StringReader(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n"));
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(bos, true, StandardCharsets.UTF_8);
        JsonRpc.serve(in, out);
        byte[] raw = bos.toByteArray();
        // UTF-8 BOM would start with EF BB BF; stdout must carry raw JSON only.
        assertFalse(raw.length >= 3 && (raw[0] & 0xFF) == 0xEF && (raw[1] & 0xFF) == 0xBB && (raw[2] & 0xFF) == 0xBF,
            "stdout must not start with a UTF-8 BOM");
        assertTrue(raw.length > 0);
        String text = new String(raw, StandardCharsets.UTF_8);
        assertTrue(text.contains("\"result\""));
    }
}
