// SPDX-License-Identifier: Apache-2.0
import Foundation

/// JSON-RPC 2.0 error codes used by the MCP protocol layer.
public enum JsonRpcError {
    public static let parseError = -32700
    public static let invalidRequest = -32600
    public static let methodNotFound = -32601
    public static let invalidParams = -32602
    public static let internalError = -32603
}

public enum McpProtocol {
    public static let protocolVersion = "2024-11-05"
    public static let serverName = "zerotrust-d2-mcp"
    public static let serverVersion = "0.1.0"
}

/// MCP stdio server (line-delimited JSON-RPC 2.0). Stdout carries JSON-RPC
/// only; logs go to stderr. No BOM, UTF-8.
///
/// The server object holds the trust configuration so tests can construct
/// isolated instances; the executable wires one from its startup flags.
public final class McpServer {
    public let config: ServerConfig

    public init(config: ServerConfig) {
        self.config = config
    }

    // ------------------------------------------------------------------
    // Response builders.
    // ------------------------------------------------------------------

    private static func encode(_ object: [String: Any]) -> String? {
        guard let data = try? JSONSerialization.data(withJSONObject: object),
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        return text
    }

    private static func errorResponse(id: Any?, code: Int, message: String) -> String {
        let body: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id ?? NSNull(),
            "error": ["code": code, "message": message] as [String: Any],
        ]
        return encode(body)
            ?? "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal\"}}"
    }

    private static func resultResponse(id: Any?, result: [String: Any]) -> String {
        let body: [String: Any] = [
            "jsonrpc": "2.0",
            "id": id ?? NSNull(),
            "result": result,
        ]
        return encode(body) ?? "{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{}}"
    }

    /// MCP tool result: {"content":[{"type":"text","text":TEXT}],"isError":B}
    private static func contentResult(text: String, isError: Bool) -> [String: Any] {
        [
            "content": [["type": "text", "text": text] as [String: Any]],
            "isError": isError,
        ]
    }

    // ------------------------------------------------------------------
    // tools/call dispatch.
    // ------------------------------------------------------------------

    private func handleToolsCall(params: [String: Any]?, id: Any?) -> String {
        let toolName = (params?["name"] as? String) ?? ""
        // Absent or non-object arguments are treated as an empty call; the
        // tools then report their required-parameter error.
        let arguments = params?["arguments"] as? [String: Any]

        let result: ToolResult
        do {
            switch toolName {
            case "verify_d2":
                result = try Tools.runVerifyD2(config: config, args: arguments)
            case "verify_evidence_pack":
                result = try Tools.runVerifyEvidencePack(config: config, args: arguments)
            case "explain_verdict":
                result = try Tools.runExplainVerdict(args: arguments)
            default:
                return Self.errorResponse(id: id, code: JsonRpcError.methodNotFound, message: "unknown tool: \(toolName)")
            }
        } catch let paramError as ToolParamError {
            // Missing/invalid arguments are reported through the MCP tool
            // result (isError:true), not as a protocol error.
            result = ToolResult(text: paramError.message, isParamError: true)
        } catch {
            return Self.errorResponse(id: id, code: JsonRpcError.internalError, message: error.localizedDescription)
        }
        return Self.resultResponse(id: id, result: Self.contentResult(text: result.text, isError: result.isParamError))
    }

    // ------------------------------------------------------------------
    // One message.
    // ------------------------------------------------------------------

    /// Handle a single line. Returns nil for notifications (silence) or the
    /// response line otherwise. Never throws.
    public func handleMessage(_ line: String) -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }

        guard let data = trimmed.data(using: .utf8),
              let parsed = (try? JSONSerialization.jsonObject(with: data)) else {
            return Self.errorResponse(id: nil, code: JsonRpcError.parseError, message: "Parse error")
        }
        guard let root = parsed as? [String: Any] else {
            return Self.errorResponse(id: nil, code: JsonRpcError.invalidRequest, message: "Invalid Request")
        }

        let id = root["id"]
        let hasId = !(id is NSNull) && id != nil

        guard let jsonrpc = root["jsonrpc"] as? String, jsonrpc == "2.0",
              let method = root["method"] as? String else {
            return Self.errorResponse(id: hasId ? id : nil, code: JsonRpcError.invalidRequest, message: "Invalid Request")
        }

        // Notifications never get a response.
        if method == "initialized" || method.hasPrefix("notifications/") || !hasId {
            return nil
        }

        let params = root["params"] as? [String: Any]

        switch method {
        case "initialize":
            let result: [String: Any] = [
                "protocolVersion": McpProtocol.protocolVersion,
                "capabilities": ["tools": [String: Any]()] as [String: Any],
                "serverInfo": [
                    "name": McpProtocol.serverName,
                    "version": McpProtocol.serverVersion,
                ] as [String: Any],
            ]
            return Self.resultResponse(id: id, result: result)
        case "ping":
            return Self.resultResponse(id: id, result: [String: Any]())
        case "tools/list":
            return Self.resultResponse(id: id, result: ["tools": ToolSpecs.all])
        case "tools/call":
            return handleToolsCall(params: params, id: id)
        default:
            return Self.errorResponse(id: id, code: JsonRpcError.methodNotFound, message: "Method not found: \(method)")
        }
    }

    // ------------------------------------------------------------------
    // Serve loop.
    // ------------------------------------------------------------------

    /// Serve line-delimited JSON-RPC from `input`, writing one response
    /// line per request to `output` (flushed immediately). Returns when the
    /// input reaches EOF.
    public func serve(input: FileHandle, output: FileHandle) {
        var buffer = Data()
        while true {
            let chunk = input.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)
            // Extract and dispatch every complete line.
            while let newlineIndex = buffer.firstIndex(of: 0x0A) {
                let lineData = buffer.subdata(in: buffer.startIndex..<newlineIndex)
                buffer.removeSubrange(buffer.startIndex...newlineIndex)
                guard let line = String(data: lineData, encoding: .utf8) else { continue }
                if let response = handleMessage(line) {
                    output.write(Data((response + "\n").utf8))
                }
            }
        }
        // Process a trailing line without a newline terminator.
        if !buffer.isEmpty, let line = String(data: buffer, encoding: .utf8) {
            if let response = handleMessage(line) {
                output.write(Data((response + "\n").utf8))
            }
        }
    }
}
