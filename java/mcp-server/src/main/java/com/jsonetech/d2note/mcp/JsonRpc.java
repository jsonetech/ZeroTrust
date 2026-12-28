// SPDX-License-Identifier: Apache-2.0
package com.jsonetech.d2note.mcp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.BufferedReader;
import java.io.IOException;

/** Line-delimited JSON-RPC 2.0 over stdio. Logs go to stderr only. */
public final class JsonRpc {
    public static final String PROTOCOL_VERSION = "2024-11-05";
    public static final String SERVER_NAME = "zerotrust-d2-mcp";
    public static final String SERVER_VERSION = "0.1.0";

    private static final int JSONRPC_PARSE_ERROR = -32700;
    private static final int JSONRPC_INVALID_REQUEST = -32600;
    private static final int JSONRPC_METHOD_NOT_FOUND = -32601;
    private static final int JSONRPC_INTERNAL_ERROR = -32603;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private JsonRpc() {}

    /**
     * Handle one line-delimited JSON-RPC message.
     *
     * @return the JSON response line, or {@code null} for notifications
     *         (no response)
     */
    public static String handleRequest(String line) {
        JsonNode req;
        try {
            req = MAPPER.readTree(line);
        } catch (Exception e) {
            return errorResponse(null, JSONRPC_PARSE_ERROR, "Parse error");
        }

        if (req == null || !req.isObject()) {
            return errorResponse(null, JSONRPC_INVALID_REQUEST, "Invalid Request");
        }

        JsonNode methodNode = req.get("method");
        boolean hasId = req.has("id");
        JsonNode idNode = hasId ? req.get("id") : null;
        if (!"2.0".equals(req.path("jsonrpc").asText("")) || methodNode == null || !methodNode.isTextual()) {
            return errorResponse(hasId ? idNode : null, JSONRPC_INVALID_REQUEST, "Invalid Request");
        }

        String method = methodNode.asText();
        // Notifications never get a response (MCP: notifications/initialized).
        if ("initialized".equals(method) || method.startsWith("notifications/") || !hasId) {
            return null;
        }

        JsonNode paramsNode = req.get("params");
        JsonNode params = paramsNode != null && paramsNode.isObject() ? paramsNode : MAPPER.createObjectNode();

        try {
            ObjectNode result;
            switch (method) {
                case "initialize" -> result = initializeResult();
                case "ping" -> result = MAPPER.createObjectNode();
                case "tools/list" -> {
                    result = MAPPER.createObjectNode();
                    result.set("tools", ToolSpecs.toolsList());
                }
                case "tools/call" -> {
                    try {
                        result = dispatchToolCall(params);
                    } catch (Tools.UnknownToolException e) {
                        return errorResponse(idNode, JSONRPC_METHOD_NOT_FOUND, e.getMessage());
                    } catch (Tools.ToolParamException e) {
                        result = wrapError(e.getMessage());
                    } catch (Exception e) {
                        result = wrapError("internal tool error: " + e.getMessage());
                    }
                }
                default -> {
                    return errorResponse(idNode, JSONRPC_METHOD_NOT_FOUND, "Method not found: " + method);
                }
            }
            return resultResponse(idNode, result);
        } catch (Exception e) {
            return errorResponse(idNode, JSONRPC_INTERNAL_ERROR, "Internal error: " + e.getMessage());
        }
    }

    /**
     * Line-delimited JSON-RPC 2.0 loop. Reads requests from {@code in},
     * writes one JSON response per line to {@code out}, flushes eagerly, and
     * logs to stderr only (stdout is reserved for JSON-RPC).
     */
    public static void serve(BufferedReader in, java.io.PrintStream out) throws IOException {
        String rawLine;
        while ((rawLine = in.readLine()) != null) {
            String line = rawLine.trim();
            if (line.isEmpty()) continue;
            String response;
            try {
                response = handleRequest(line);
            } catch (Exception e) {
                System.err.println("MCP error: " + e.getMessage());
                continue;
            }
            if (response != null) {
                out.println(response);
                out.flush();
            }
        }
    }

    // ------------------------------------------------------------------
    // Dispatch
    // ------------------------------------------------------------------

    private static ObjectNode dispatchToolCall(JsonNode params) throws Exception {
        String name = params.path("name").asText("");
        JsonNode argsNode = params.get("arguments");
        JsonNode args = argsNode != null && argsNode.isObject() ? argsNode : MAPPER.createObjectNode();
        switch (name) {
            case "verify_d2" -> {
                return wrapResult(Tools.runVerifyD2(args));
            }
            case "verify_evidence_pack" -> {
                return wrapResult(Tools.runVerifyEvidencePack(args));
            }
            case "explain_verdict" -> {
                return wrapResultText(Tools.explainVerdict(args));
            }
            default -> {
                throw new Tools.UnknownToolException("unknown tool: " + name);
            }
        }
    }

    // ------------------------------------------------------------------
    // Envelopes
    // ------------------------------------------------------------------

    private static ObjectNode initializeResult() {
        ObjectNode result = MAPPER.createObjectNode();
        result.put("protocolVersion", PROTOCOL_VERSION);
        ObjectNode capabilities = result.putObject("capabilities");
        capabilities.putObject("tools");
        ObjectNode serverInfo = result.putObject("serverInfo");
        serverInfo.put("name", SERVER_NAME);
        serverInfo.put("version", SERVER_VERSION);
        return result;
    }

    /** MCP tool success: content:[{type:"text",text:JSON}] with isError:false. */
    private static ObjectNode wrapResult(ObjectNode payload) throws IOException {
        return contentResult(MAPPER.writeValueAsString(payload), false);
    }

    /** MCP tool success carrying plain text (explain_verdict). */
    private static ObjectNode wrapResultText(String text) {
        return contentResult(text, false);
    }

    /** MCP tool error: content with isError:true. */
    private static ObjectNode wrapError(String text) {
        return contentResult(text, true);
    }

    private static ObjectNode contentResult(String text, boolean isError) {
        ObjectNode wrap = MAPPER.createObjectNode();
        ObjectNode textItem = wrap.putArray("content").addObject();
        textItem.put("type", "text");
        textItem.put("text", text);
        wrap.put("isError", isError);
        return wrap;
    }

    private static String resultResponse(JsonNode id, ObjectNode result) throws IOException {
        ObjectNode resp = MAPPER.createObjectNode();
        resp.put("jsonrpc", "2.0");
        resp.set("id", id != null ? id : MAPPER.nullNode());
        resp.set("result", result);
        return MAPPER.writeValueAsString(resp);
    }

    private static String errorResponse(JsonNode id, int code, String message) {
        try {
            ObjectNode resp = MAPPER.createObjectNode();
            resp.put("jsonrpc", "2.0");
            resp.set("id", id != null ? id : MAPPER.nullNode());
            ObjectNode err = resp.putObject("error");
            err.put("code", code);
            err.put("message", message);
            return MAPPER.writeValueAsString(resp);
        } catch (IOException e) {
            // writeValueAsString on an ObjectNode never throws for valid JSON trees.
            return "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";
        }
    }
}
