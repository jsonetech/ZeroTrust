using System.Text.Json;
using System.Text.Json.Nodes;

namespace D2Note.McpServer;

/// <summary>Line-delimited JSON-RPC 2.0 layer for MCP over stdio.</summary>
public static class JsonRpc
{
    public const string ProtocolVersion = "2024-11-05";
    public const string ServerName = "zerotrust-d2-mcp";
    public const string ServerVersion = "0.1.0";

    public const int JsonRpcParseError = -32700;
    public const int JsonRpcInvalidRequest = -32600;
    public const int JsonRpcMethodNotFound = -32601;
    public const int JsonRpcInvalidParams = -32602;
    public const int JsonRpcInternalError = -32603;

    /// <summary>
    /// Handle one line-delimited JSON-RPC message. Returns the JSON response
    /// line, or null for notifications (no response).
    /// </summary>
    public static string? HandleRequest(string line)
    {
        JsonNode? reqNode;
        try
        {
            reqNode = JsonNode.Parse(line);
        }
        catch (JsonException)
        {
            return Response(null, error: ErrorObject(JsonRpcParseError, "Parse error"));
        }

        if (reqNode is not JsonObject req)
            return Response(null, error: ErrorObject(JsonRpcInvalidRequest, "Invalid Request"));

        var hasId = req.ContainsKey("id");
        var idNode = hasId ? req["id"]?.DeepClone() : null;

        if (req["jsonrpc"] is not JsonValue rpcVal || !rpcVal.TryGetValue<string>(out var rpc) || rpc != "2.0" ||
            req["method"] is not JsonValue methodVal || !methodVal.TryGetValue<string>(out var method))
        {
            return Response(hasId ? idNode : null,
                error: ErrorObject(JsonRpcInvalidRequest, "Invalid Request"));
        }

        // Notifications never get a response (MCP: notifications/initialized).
        if (method == "initialized" || method.StartsWith("notifications/", StringComparison.Ordinal) || !hasId)
            return null;

        var @params = req["params"] as JsonObject ?? new JsonObject();

        JsonObject result;
        switch (method)
        {
            case "initialize":
                result = new JsonObject
                {
                    ["protocolVersion"] = ProtocolVersion,
                    ["capabilities"] = new JsonObject { ["tools"] = new JsonObject() },
                    ["serverInfo"] = new JsonObject
                    {
                        ["name"] = ServerName,
                        ["version"] = ServerVersion,
                    },
                };
                break;

            case "ping":
                result = new JsonObject();
                break;

            case "tools/list":
                result = new JsonObject { ["tools"] = ToolSpecs.Build() };
                break;

            case "tools/call":
                try
                {
                    result = DispatchToolCall(@params);
                }
                catch (UnknownToolException ex)
                {
                    return Response(idNode, error: ErrorObject(JsonRpcMethodNotFound, ex.Message));
                }
                catch (ToolParamException ex)
                {
                    result = WrapError(ex.Message);
                }
                catch (Exception ex)
                {
                    result = WrapError($"internal tool error: {ex.Message}");
                }
                break;

            default:
                return Response(idNode, error: ErrorObject(JsonRpcMethodNotFound, $"Method not found: {method}"));
        }

        return Response(idNode, result: result);
    }

    /// <summary>Dispatch a tools/call request to the registered tools.</summary>
    public static JsonObject DispatchToolCall(JsonObject? @params)
    {
        @params ??= new JsonObject();
        var name = @params["name"] is JsonValue nv && nv.TryGetValue<string>(out var n) ? n : null;
        var args = @params["arguments"] as JsonObject ?? new JsonObject();

        switch (name)
        {
            case "verify_d2":
                return WrapResult(Tools.RunVerifyD2(args));
            case "verify_evidence_pack":
                return WrapResult(Tools.RunVerifyEvidencePack(args));
            case "explain_verdict":
                return WrapResult(Tools.ExplainVerdict(args));
            default:
                throw new UnknownToolException($"unknown tool: {name}");
        }
    }

    /// <summary>Line-delimited JSON-RPC 2.0 loop over stdio. Logs go to stderr only.</summary>
    public static void Serve(TextReader? input = null, TextWriter? output = null)
    {
        var reader = input ?? Console.In;
        var writer = output ?? Console.Out;
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            line = line.Trim();
            if (line.Length == 0)
                continue;
            string? response;
            try
            {
                response = HandleRequest(line);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"MCP error: {ex.Message}");
                continue;
            }
            if (response is not null)
            {
                writer.WriteLine(response);
                writer.Flush();
            }
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static string Response(JsonNode? id, JsonObject? result = null, JsonObject? error = null)
    {
        var resp = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id,
        };
        if (error is not null)
            resp["error"] = error;
        else
            resp["result"] = result;
        return resp.ToJsonString();
    }

    private static JsonObject ErrorObject(int code, string message) =>
        new() { ["code"] = code, ["message"] = message };

    private static JsonObject WrapResult(object payload) =>
        new()
        {
            ["content"] = new JsonArray(new JsonObject
            {
                ["type"] = "text",
                ["text"] = payload switch
                {
                    string text => text,
                    JsonNode node => node.ToJsonString(),
                    _ => payload.ToString() ?? "",
                },
            }),
            ["isError"] = false,
        };

    private static JsonObject WrapError(string text) =>
        new()
        {
            ["content"] = new JsonArray(new JsonObject
            {
                ["type"] = "text",
                ["text"] = text,
            }),
            ["isError"] = true,
        };
}
