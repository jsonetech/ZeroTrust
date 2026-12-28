// SPDX-License-Identifier: Apache-2.0
import D2Note
import D2NoteMcpServer
import Foundation
import XCTest

/// Tests for the Swift MCP server, mirroring the C/Java MCP server tests:
/// the 9 mandated vector groups, the OK cases, explain_verdict, the
/// fail-closed trust rules, the startup flag parsing, and the trust-anchor
/// merge. All cosignatures and retention seals are real Ed25519 signatures
/// generated with libsodium from deterministic seeds (SHA-256 of fixed
/// labels), exactly like the C/Java/TypeScript/Python fixtures.
final class McpServerTests: XCTestCase {
    private var tmpRoot: String = ""

    override func setUp() {
        super.setUp()
        tmpRoot = Fixtures.makeTempDir("root")
    }

    override func tearDown() {
        try? FileManager.default.removeItem(atPath: tmpRoot)
        super.tearDown()
    }

    // ------------------------------------------------------------------
    // Helpers.
    // ------------------------------------------------------------------

    private func path(_ name: String) -> String {
        (tmpRoot as NSString).appendingPathComponent(name)
    }

    private func parseJSON(_ text: String) -> [String: Any]? {
        guard let data = text.data(using: .utf8) else { return nil }
        return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    }

    private func runD2(_ config: ServerConfig, _ args: [String: Any]?) throws -> (payload: [String: Any], paramError: Bool) {
        let result = try Tools.runVerifyD2(config: config, args: args)
        let payload = try XCTUnwrap(parseJSON(result.text), "verify_d2 payload is not JSON: \(result.text)")
        return (payload, result.isParamError)
    }

    private func runPack(_ config: ServerConfig, _ args: [String: Any]?) throws -> (payload: [String: Any], paramError: Bool) {
        let result = try Tools.runVerifyEvidencePack(config: config, args: args)
        let payload = try XCTUnwrap(parseJSON(result.text), "verify_evidence_pack payload is not JSON: \(result.text)")
        return (payload, result.isParamError)
    }

    private func expectPayload(
        _ payload: [String: Any],
        ok: Bool,
        status: String,
        exitCode: Int,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertEqual(payload["ok"] as? Bool, ok, file: file, line: line)
        XCTAssertEqual(payload["status"] as? String, status, file: file, line: line)
        XCTAssertEqual(payload["exit_code"] as? Int, exitCode, file: file, line: line)
    }

    private func rpc(_ server: McpServer, _ request: String, file: StaticString = #filePath, line: UInt = #line) throws -> [String: Any] {
        let response = try XCTUnwrap(server.handleMessage(request), "expected a response, got notification/silence", file: file, line: line)
        return try XCTUnwrap(parseJSON(response), "response is not JSON: \(response)", file: file, line: line)
    }

    private func expectRpcError(
        _ server: McpServer,
        _ request: String,
        code expected: Int,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let root = try rpc(server, request, file: file, line: line)
        let error = try XCTUnwrap(root["error"] as? [String: Any], file: file, line: line)
        XCTAssertEqual(error["code"] as? Int, expected, file: file, line: line)
    }

    /// Parse result.content[0].text of a tools/call response.
    private func rpcToolContent(
        _ server: McpServer,
        _ request: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> (isError: Bool, text: String) {
        let root = try rpc(server, request, file: file, line: line)
        let result = try XCTUnwrap(root["result"] as? [String: Any], "missing result object", file: file, line: line)
        let isError = (result["isError"] as? Bool) ?? false
        let content = try XCTUnwrap(result["content"] as? [[String: Any]], "missing content array", file: file, line: line)
        let first = try XCTUnwrap(content.first, "content array is empty", file: file, line: line)
        XCTAssertEqual(first["type"] as? String, "text", file: file, line: line)
        let text = try XCTUnwrap(first["text"] as? String, "missing content[0].text", file: file, line: line)
        return (isError, text)
    }

    // ------------------------------------------------------------------
    // Group 1: no trusted keys + valid note with cosignatures -> exit 17,
    // never 0.
    // ------------------------------------------------------------------

    func testGroup1NoTrustedKeysExit17() throws {
        let config = ServerConfig()
        let bundle = Fixtures.makeBundle(path("bundle_g1"), note: Fixtures.buildNote(Fixtures.origin, .zero))
        let (payload, paramError) = try runD2(config, ["bundle_dir": bundle])
        XCTAssertFalse(paramError)
        expectPayload(payload, ok: false, status: "FAIL", exitCode: 17)
    }

    // ------------------------------------------------------------------
    // Group 2: allow_unverified without trusted keys -> UNVERIFIED, exit
    // 17 (d2) / 18 (pack), never 0.
    // ------------------------------------------------------------------

    func testGroup2AllowUnverified() throws {
        let config = ServerConfig()
        let bundle = Fixtures.makeBundle(path("bundle_g2"), note: Fixtures.buildNote(Fixtures.origin, .zero))

        let (d2, _) = try runD2(config, ["bundle_dir": bundle, "allow_unverified": true])
        expectPayload(d2, ok: false, status: "UNVERIFIED", exitCode: 17)

        let pack = Fixtures.makePack(path("pack_g2"), sealJson: nil)
        let (ev, _) = try runPack(config, ["pack_dir": pack, "allow_unverified": true])
        expectPayload(ev, ok: false, status: "UNVERIFIED", exitCode: 18)
    }

    // ------------------------------------------------------------------
    // Group 3: policy LogVkey for origin but note lacks log signature ->
    // exit 18.
    // ------------------------------------------------------------------

    func testGroup3LogvkeyExit18() throws {
        let config = ServerConfig()
        let logOrigin = "custom-log/v1"
        let kid = D2NoteCrypto.deriveKeyId(name: logOrigin, typ: D2NoteCrypto.payloadTypeLog, publicKey: Fixtures.pubW1)
        let kidHex = D2NoteCrypto.bytesToHex(kid)
        let policyPath = path("policy_g3.json")
        Fixtures.writeText(
            policyPath,
            "{\"logs\":[{\"origin\":\"\(logOrigin)\",\"key_id\":\"\(kidHex)\",\"public_key\":\"\(Fixtures.pubW1Hex)\"}]}"
        )

        let bundle = Fixtures.makeBundle(path("bundle_g3"), note: Fixtures.buildNote(logOrigin, .zero))
        let (payload, _) = try runD2(config, ["bundle_dir": bundle, "policy_file": policyPath])
        expectPayload(payload, ok: false, status: "FAIL", exitCode: 18)
    }

    // ------------------------------------------------------------------
    // Group 4: fabricated evidence pack (fake seal, no real signatures) ->
    // exit 10 or 18, never 0.
    // ------------------------------------------------------------------

    func testGroup4FabricatedPack() throws {
        let config = ServerConfig()
        let pack = Fixtures.makePack(path("pack_g4"), sealJson: nil)

        // Fabricated seal: valid shape, trusted key id, but garbage
        // kid/hash/signature.
        let fabricatedSeal =
            "{\"receiptId\":\"seal-1\",\"alg\":\"Ed25519\"," +
            "\"kid\":\"0000000000000000\"," +
            "\"payloadSha256\":\"\(String(repeating: "0", count: 64))\"," +
            "\"publicKeyHex\":\"\(Fixtures.pubW1Hex)\"," +
            "\"signatureHex\":\"\(String(repeating: "0", count: 128))\"}"
        Fixtures.writeText((pack as NSString).appendingPathComponent("retentionSeal.json"), fabricatedSeal)

        let keys = Fixtures.writeKeysDir(path("keys_g4"), ["w1": Fixtures.pubW1Hex])
        let (payload, _) = try runPack(config, ["pack_dir": pack, "trust_keys_dir": keys])

        let exitCode = try XCTUnwrap(payload["exit_code"] as? Int)
        XCTAssertTrue(exitCode == 10 || exitCode == 18, "fabricated pack must exit 10 or 18, got \(exitCode)")
        XCTAssertFalse(payload["ok"] as? Bool ?? true)
    }

    // ------------------------------------------------------------------
    // Group 5: tampered manifest (one byte modified after sealing) ->
    // exit 10.
    // ------------------------------------------------------------------

    func testGroup5TamperedManifest() throws {
        let config = ServerConfig()
        let pack = Fixtures.makePack(path("pack_g5"), sealJson: nil)

        let seal = Fixtures.sealJson(for: Array(Fixtures.manifestJson.utf8), priv: Fixtures.privW1)
        Fixtures.writeText((pack as NSString).appendingPathComponent("retentionSeal.json"), seal)

        // Flip one byte of the sealed manifest: "art.9" -> "art.8".
        var manifest = Fixtures.manifestJson
        guard let range = manifest.range(of: "art.9") else {
            return XCTFail("manifest fixture must contain \"art.9\"")
        }
        manifest.replaceSubrange(range, with: "art.8")
        Fixtures.writeText((pack as NSString).appendingPathComponent("manifest.json"), manifest)

        let keys = Fixtures.writeKeysDir(path("keys_g5"), ["w1": Fixtures.pubW1Hex])
        let (payload, _) = try runPack(config, ["pack_dir": pack, "trust_keys_dir": keys])
        expectPayload(payload, ok: false, status: "FAIL", exitCode: 10)
    }

    // ------------------------------------------------------------------
    // Group 6: OK cases -> exit 0, ok true.
    // ------------------------------------------------------------------

    func testGroup6OkCases() throws {
        // 6a: real cosignatures + matching witness keys dir -> OK/0.
        var config = ServerConfig()
        let bundle = Fixtures.makeBundle(path("bundle_g6"), note: Fixtures.buildNote(Fixtures.origin, .real))
        let keys = Fixtures.writeKeysDir(path("keys_g6"), ["w1": Fixtures.pubW1Hex, "w2": Fixtures.pubW2Hex])
        let (a, _) = try runD2(config, ["bundle_dir": bundle, "witness_keys_dir": keys])
        expectPayload(a, ok: true, status: "OK", exitCode: 0)

        // 6b: per-call policy file with matching witnesses -> OK/0,
        // verified == 2.
        let policyPath = path("policy_g6.json")
        Fixtures.writeText(
            policyPath,
            "{\"witnesses\":[{\"name\":\"w1\",\"operator\":\"org-a\",\"vkey\":\"\(Fixtures.pubW1Hex)\"}," +
            "{\"name\":\"w2\",\"operator\":\"org-b\",\"vkey\":\"\(Fixtures.pubW2Hex)\"}]}"
        )
        let (b, _) = try runD2(config, ["bundle_dir": bundle, "policy_file": policyPath])
        expectPayload(b, ok: true, status: "OK", exitCode: 0)
        let detailsB = try XCTUnwrap(b["details"] as? [String: Any])
        XCTAssertEqual(detailsB["verified"] as? Int, 2)

        // 6c: real retention seal + matching trust keys dir -> OK/0.
        let pack = Fixtures.makePack(path("pack_g6"), sealJson: nil)
        let seal = Fixtures.sealJson(for: Array(Fixtures.manifestJson.utf8), priv: Fixtures.privW1)
        Fixtures.writeText((pack as NSString).appendingPathComponent("retentionSeal.json"), seal)
        let packKeys = Fixtures.writeKeysDir(path("keys_g6pack"), ["w1": Fixtures.pubW1Hex])
        let (c, _) = try runPack(config, ["pack_dir": pack, "trust_keys_dir": packKeys])
        expectPayload(c, ok: true, status: "OK", exitCode: 0)

        // 6d: server-side --trusted-key anchors authenticate the seal with
        // no per-call trust source -> OK/0.
        config = ServerConfig()
        XCTAssertTrue(config.addTrustedKeyHex(Fixtures.pubW1Hex))
        let (d, _) = try runPack(config, ["pack_dir": pack])
        expectPayload(d, ok: true, status: "OK", exitCode: 0)
    }

    // ------------------------------------------------------------------
    // Group 7: fail-open guard and trust-anchor rules.
    // ------------------------------------------------------------------

    func testGroup7FailOpenGuard() throws {
        // 7a: keys provided but no cosignature verifies -> FAIL 17 even
        // with allow_unverified=true (fail-open guard).
        var config = ServerConfig()
        let bundle = Fixtures.makeBundle(path("bundle_g7"), note: Fixtures.buildNote(Fixtures.origin, .tampered))
        let keys = Fixtures.writeKeysDir(path("keys_g7"), ["w1": Fixtures.pubW1Hex, "w2": Fixtures.pubW2Hex])
        let (a, _) = try runD2(config, ["bundle_dir": bundle, "witness_keys_dir": keys, "allow_unverified": true])
        expectPayload(a, ok: false, status: "FAIL", exitCode: 17)

        // 7b: server --trusted-key anchors are receipt keys, never
        // cosignature witnesses: alone they can never make verify_d2
        // return OK/0.
        config = ServerConfig()
        config.addTrustedKeyHex(Fixtures.pubW1Hex)
        let bundle7b = Fixtures.makeBundle(path("bundle_g7b"), note: Fixtures.buildNote(Fixtures.origin, .real))
        let (b, _) = try runD2(config, ["bundle_dir": bundle7b])
        expectPayload(b, ok: false, status: "FAIL", exitCode: 17)

        // 7c: invalid per-call policy file is ignored; fail-closed is
        // preserved.
        config = ServerConfig()
        let badPolicy = path("bad_policy_g7.json")
        Fixtures.writeText(badPolicy, "this is not json")
        let bundle7c = Fixtures.makeBundle(path("bundle_g7c"), note: Fixtures.buildNote(Fixtures.origin, .zero))
        let (c, _) = try runD2(config, ["bundle_dir": bundle7c, "policy_file": badPolicy])
        expectPayload(c, ok: false, status: "FAIL", exitCode: 17)

        // 7d: legacy origin -> exit 17.
        config = ServerConfig()
        let bundle7d = Fixtures.makeBundle(path("bundle_g7d"), note: Fixtures.buildNote(Fixtures.legacyOrigin, .zero))
        let (d, _) = try runD2(config, ["bundle_dir": bundle7d])
        expectPayload(d, ok: false, status: "FAIL", exitCode: 17)

        // 7e: witness-dir merge must not drop server receipt keys (the
        // manual merge in PolicySources preserves every anchor).
        config = ServerConfig()
        config.addTrustedKeyHex(Fixtures.pubW1Hex)
        let keys7e = Fixtures.writeKeysDir(path("keys_g7e"), ["w2": Fixtures.pubW2Hex])
        let sources = PolicySources.build(config: config, policyFile: nil, witnessKeysDir: keys7e, trustKeysDir: nil)
        XCTAssertTrue(sources.keysProvided)
        XCTAssertEqual(sources.policy.witnessPublicKey("w2"), Fixtures.pubW2)
        XCTAssertTrue(sources.trustedReceiptKeys.contains(Fixtures.pubW1), "server receipt key must survive the witness-dir merge")

        // 7f: missing bundle_dir -> param error.
        config = ServerConfig()
        XCTAssertThrowsError(try Tools.runVerifyD2(config: config, args: nil)) { error in
            guard let paramError = error as? ToolParamError else {
                return XCTFail("expected ToolParamError, got \(error)")
            }
            XCTAssertTrue(paramError.message.contains("bundle_dir"))
        }
    }

    // ------------------------------------------------------------------
    // Extra tool-level edge cases.
    // ------------------------------------------------------------------

    func testToolEdges() throws {
        let config = ServerConfig()

        // Unreadable bundle -> exit 3.
        let (a, _) = try runD2(config, ["bundle_dir": path("does-not-exist")])
        expectPayload(a, ok: false, status: "FAIL", exitCode: 3)

        // Empty evidence pack dir (no manifest.json) -> exit 3.
        let emptyPack = path("empty_pack")
        try? FileManager.default.createDirectory(atPath: emptyPack, withIntermediateDirectories: true)
        let (b, _) = try runPack(config, ["pack_dir": emptyPack])
        expectPayload(b, ok: false, status: "FAIL", exitCode: 3)

        // Evidence pack with a valid seal but no trust keys anywhere ->
        // exit 18.
        let pack = Fixtures.makePack(path("pack_edge"), sealJson: nil)
        let seal = Fixtures.sealJson(for: Array(Fixtures.manifestJson.utf8), priv: Fixtures.privW1)
        Fixtures.writeText((pack as NSString).appendingPathComponent("retentionSeal.json"), seal)
        let (c, _) = try runPack(config, ["pack_dir": pack])
        expectPayload(c, ok: false, status: "FAIL", exitCode: 18)

        // Missing pack_dir -> param error.
        XCTAssertThrowsError(try Tools.runVerifyEvidencePack(config: config, args: nil)) { error in
            guard let paramError = error as? ToolParamError else {
                return XCTFail("expected ToolParamError, got \(error)")
            }
            XCTAssertTrue(paramError.message.contains("pack_dir"))
        }
    }

    // ------------------------------------------------------------------
    // Group 8: explain_verdict.
    // ------------------------------------------------------------------

    private func explain(_ args: [String: Any]?) throws -> String {
        let result = try Tools.runExplainVerdict(args: args)
        XCTAssertFalse(result.isParamError)
        return result.text
    }

    func testGroup8ExplainVerdict() throws {
        for code in [0, 10, 17, 18] {
            let text = try explain(["exit_code": code])
            XCTAssertTrue(text.contains(String(code)), "explain(\(code)) should mention the code: \(text)")
        }
        XCTAssertTrue(try explain(["status": "UNVERIFIED"]).contains("UNVERIFIED"))
        XCTAssertTrue(try explain(["status": "OK"]).contains("OK"))
        XCTAssertTrue(try explain(["status": "FAIL"]).contains("FAIL"))
        XCTAssertTrue(try explain(["status": "WEIRD"]).contains("Unknown status"))

        // Missing input -> param error.
        XCTAssertThrowsError(try Tools.runExplainVerdict(args: [:])) { error in
            guard let paramError = error as? ToolParamError else {
                return XCTFail("expected ToolParamError, got \(error)")
            }
            XCTAssertTrue(paramError.message.contains("requires"))
        }

        // Present-but-wrong-typed arguments are param errors.
        XCTAssertThrowsError(try Tools.runExplainVerdict(args: ["status": 5])) { error in
            guard let paramError = error as? ToolParamError else {
                return XCTFail("expected ToolParamError, got \(error)")
            }
            XCTAssertTrue(paramError.message.contains("status must be a string"))
        }
        XCTAssertThrowsError(try Tools.runExplainVerdict(args: ["exit_code": "x"])) { error in
            guard let paramError = error as? ToolParamError else {
                return XCTFail("expected ToolParamError, got \(error)")
            }
            XCTAssertTrue(paramError.message.contains("exit_code must be an integer"))
        }
    }

    // ------------------------------------------------------------------
    // Group 9: JSON-RPC protocol layer.
    // ------------------------------------------------------------------

    func testGroup9Protocol() throws {
        let server = McpServer(config: ServerConfig())

        // initialize.
        do {
            let root = try rpc(server, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}")
            XCTAssertEqual(root["id"] as? Int, 1)
            let result = try XCTUnwrap(root["result"] as? [String: Any])
            XCTAssertEqual(result["protocolVersion"] as? String, "2024-11-05")
            let capabilities = try XCTUnwrap(result["capabilities"] as? [String: Any])
            XCTAssertNotNil(capabilities["tools"] as? [String: Any])
            let serverInfo = try XCTUnwrap(result["serverInfo"] as? [String: Any])
            XCTAssertEqual(serverInfo["name"] as? String, "zerotrust-d2-mcp")
            XCTAssertEqual(serverInfo["version"] as? String, "0.1.0")
        }

        // Notifications are silenced.
        XCTAssertNil(server.handleMessage("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"))
        XCTAssertNil(server.handleMessage("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\"}"))
        XCTAssertNil(server.handleMessage("{\"jsonrpc\":\"2.0\",\"method\":\"no/such/method\"}"))

        // ping -> {}.
        do {
            let root = try rpc(server, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}")
            let result = try XCTUnwrap(root["result"] as? [String: Any])
            XCTAssertTrue(result.isEmpty)
        }

        // tools/list -> 3 tools with schemas.
        do {
            let root = try rpc(server, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}")
            let result = try XCTUnwrap(root["result"] as? [String: Any])
            let tools = try XCTUnwrap(result["tools"] as? [[String: Any]])
            XCTAssertEqual(tools.count, 3)
            XCTAssertEqual(tools[0]["name"] as? String, "verify_d2")
            XCTAssertEqual(tools[1]["name"] as? String, "verify_evidence_pack")
            XCTAssertEqual(tools[2]["name"] as? String, "explain_verdict")
            for tool in tools {
                let schema = try XCTUnwrap(tool["inputSchema"] as? [String: Any])
                XCTAssertEqual(schema["type"] as? String, "object")
                XCTAssertFalse((tool["description"] as? String ?? "").isEmpty)
            }
            let required0 = try XCTUnwrap((tools[0]["inputSchema"] as? [String: Any])?["required"] as? [String])
            XCTAssertEqual(required0.first, "bundle_dir")
            let required1 = try XCTUnwrap((tools[1]["inputSchema"] as? [String: Any])?["required"] as? [String])
            XCTAssertEqual(required1.first, "pack_dir")
        }

        // Protocol errors.
        try expectRpcError(server, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"no/such/method\"}", code: -32601)
        do {
            let root = try rpc(server, "this is not json")
            let error = try XCTUnwrap(root["error"] as? [String: Any])
            XCTAssertEqual(error["code"] as? Int, -32700)
            XCTAssertTrue(root["id"] is NSNull, "parse error must answer with id null")
        }
        try expectRpcError(server, "{\"id\":5,\"method\":\"initialize\"}", code: -32600)
        try expectRpcError(server, "[1,2,3]", code: -32600)

        // tools/call: verify_d2 fail-closed over the full JSON-RPC path.
        do {
            let bundle = Fixtures.makeBundle(path("bundle_g9"), note: Fixtures.buildNote(Fixtures.origin, .zero))
            let line = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\"," +
                "\"params\":{\"name\":\"verify_d2\",\"arguments\":{\"bundle_dir\":\"\(bundle)\"}}}"
            let (isError, text) = try rpcToolContent(server, line)
            XCTAssertFalse(isError)
            let payload = try XCTUnwrap(parseJSON(text))
            XCTAssertFalse(payload["ok"] as? Bool ?? true)
            XCTAssertEqual(payload["exit_code"] as? Int, 17)
            // The request id is echoed back.
            let root = try rpc(server, line)
            XCTAssertEqual(root["id"] as? Int, 6)
        }

        // tools/call: verify_evidence_pack fail-closed -> exit 18.
        do {
            let pack = Fixtures.makePack(path("pack_g9"), sealJson: nil)
            let line = "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\"," +
                "\"params\":{\"name\":\"verify_evidence_pack\",\"arguments\":{\"pack_dir\":\"\(pack)\"}}}"
            let (isError, text) = try rpcToolContent(server, line)
            XCTAssertFalse(isError)
            let payload = try XCTUnwrap(parseJSON(text))
            XCTAssertEqual(payload["exit_code"] as? Int, 18)
            XCTAssertFalse(payload["ok"] as? Bool ?? true)
        }

        // tools/call: unknown tool -> -32601.
        try expectRpcError(
            server,
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"nope\",\"arguments\":{}}}",
            code: -32601
        )

        // tools/call: missing required param -> isError true.
        do {
            let line = "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\"," +
                "\"params\":{\"name\":\"verify_d2\",\"arguments\":{}}}"
            let (isError, text) = try rpcToolContent(server, line)
            XCTAssertTrue(isError)
            XCTAssertTrue(text.contains("bundle_dir"))
        }

        // tools/call: explain_verdict returns plain text (not JSON).
        do {
            let line = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\"," +
                "\"params\":{\"name\":\"explain_verdict\",\"arguments\":{\"exit_code\":17}}}"
            let (isError, text) = try rpcToolContent(server, line)
            XCTAssertFalse(isError)
            XCTAssertTrue(text.contains("17"))
            XCTAssertNil(parseJSON(text), "explain_verdict text must not be a JSON payload")
        }
    }

    /// Serve end-to-end: ping + notification silenced + blank + bad json ->
    /// exactly 2 responses; no BOM on stdout.
    func testGroup9ServeLoop() throws {
        let server = McpServer(config: ServerConfig())
        let inputPath = path("serve_in.txt")
        let outputPath = path("serve_out.txt")
        Fixtures.writeText(
            inputPath,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n" +
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n" +
            "\n" +
            "bad json\n"
        )
        Fixtures.writeText(outputPath, "")

        let input = try XCTUnwrap(FileHandle(forReadingAtPath: inputPath))
        let output = try XCTUnwrap(FileHandle(forWritingAtPath: outputPath))
        server.serve(input: input, output: output)
        input.closeFile()
        output.closeFile()

        let outData = try XCTUnwrap(FileHandle(forReadingAtPath: outputPath)?.readDataToEndOfFile())
        XCTAssertGreaterThan(outData.count, 0)
        // stdout must start with raw JSON, not a UTF-8 BOM.
        let bytes = [UInt8](outData)
        XCTAssertFalse(bytes.count >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF, "output must not start with a BOM")

        let text = try XCTUnwrap(String(data: outData, encoding: .utf8))
        let lines = text.split(separator: "\n")
        XCTAssertEqual(lines.count, 2, "expected exactly 2 responses, got: \(text)")

        let first = try XCTUnwrap(parseJSON(String(lines[0])))
        let firstResult = try XCTUnwrap(first["result"] as? [String: Any])
        XCTAssertTrue(firstResult.isEmpty, "first response must be the ping result")

        let second = try XCTUnwrap(parseJSON(String(lines[1])))
        let secondError = try XCTUnwrap(second["error"] as? [String: Any])
        XCTAssertEqual(secondError["code"] as? Int, -32700)
    }

    // ------------------------------------------------------------------
    // Startup flags.
    // ------------------------------------------------------------------

    func testStartupFlags() throws {
        // Roundtrip: two keys (both --flag VALUE and --flag=VALUE forms).
        do {
            let config = ServerConfig()
            let startup = ServerConfig.parseArguments(
                ["--trusted-key", Fixtures.pubW1Hex, "--trusted-key=\(Fixtures.pubW2Hex)", "--parse-only"],
                into: config
            )
            XCTAssertTrue(startup.ok)
            XCTAssertTrue(startup.parseOnly)
            XCTAssertEqual(config.trustedKeys.count, 2)
            XCTAssertEqual(config.trustedKeys[0], Fixtures.pubW1)
            XCTAssertEqual(config.trustedKeys[1], Fixtures.pubW2)
        }

        // Rejections: non-hex, zero key, missing value, unknown flag.
        XCTAssertFalse(ServerConfig.parseArguments(["--trusted-key", "zzzz"], into: ServerConfig()).ok)
        XCTAssertFalse(ServerConfig.parseArguments(["--trusted-key", String(repeating: "0", count: 64)], into: ServerConfig()).ok)
        XCTAssertFalse(ServerConfig.parseArguments(["--trusted-key"], into: ServerConfig()).ok)
        XCTAssertFalse(ServerConfig.parseArguments(["--nope"], into: ServerConfig()).ok)

        // --help.
        do {
            let config = ServerConfig()
            let startup = ServerConfig.parseArguments(["--help"], into: config)
            XCTAssertTrue(startup.ok)
            XCTAssertTrue(startup.help)
        }

        // --trusted-policy loads the policy into the server configuration.
        do {
            let policyPath = path("policy_flags.json")
            Fixtures.writeText(policyPath, "{\"receipt_keys\":[\"\(Fixtures.pubW1Hex)\"]}")
            let config = ServerConfig()
            let startup = ServerConfig.parseArguments(["--trusted-policy", policyPath], into: config)
            XCTAssertTrue(startup.ok)
            XCTAssertNotNil(config.trustedPolicy)
            let sources = PolicySources.build(config: config, policyFile: nil, witnessKeysDir: nil, trustKeysDir: nil)
            XCTAssertTrue(sources.keysProvided)
            XCTAssertTrue(sources.trustedReceiptKeys.contains(Fixtures.pubW1))
        }

        // Invalid --trusted-policy file -> parse failure (exit 2 path).
        XCTAssertFalse(ServerConfig.parseArguments(["--trusted-policy", path("missing.json")], into: ServerConfig()).ok)
    }

    // ------------------------------------------------------------------
    // Main entry (--parse-only).
    // ------------------------------------------------------------------

    func testMainParseOnly() {
        XCTAssertEqual(McpServerMain.run(args: ["--parse-only"]), 0)
        XCTAssertEqual(McpServerMain.run(args: ["--trusted-key", Fixtures.pubW1Hex, "--parse-only"]), 0)
        XCTAssertEqual(McpServerMain.run(args: ["--trusted-key", "zzzz"]), 2)
    }
}
