using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using D2Note.Verify;
using Xunit;
using static D2Note.McpServer.Tests.Fixtures;

namespace D2Note.McpServer.Tests;

/// <summary>
/// Tests for the ZeroTrust D2/C2SP MCP stdio server (C#). Covers the 5
/// mandatory negative vectors, the OK case, explain_verdict, the fail-closed
/// trust rules, the JSON-RPC protocol layer, and the startup flag parsing.
/// Mirrors python/mcp-server/test_mcp_server.py.
/// </summary>
public sealed class McpServerTests
{
    public McpServerTests()
    {
        // Every test starts from a server with no trust anchors configured
        // (mirrors the autouse _clean_server_config fixture in Python).
        ServerConfig.Reset();
    }

    // ------------------------------------------------------------------
    // verify_d2 — mandatory negative vectors + OK case
    // ------------------------------------------------------------------

    [Fact]
    public void VerifyD2_NoTrustedKeys_FailsExit17()
    {
        var bundle = TmpDir();
        MakeBundle(bundle, ZeroSigNote());

        var result = Tools.RunVerifyD2(Args(("bundle_dir", bundle), ("allow_unverified", false)));

        Assert.Equal(17, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
        Assert.Equal("FAIL", result["status"]!.GetValue<string>());
    }

    [Fact]
    public void VerifyD2_AllowUnverifiedWithoutKeys_IsUnverifiedExit17()
    {
        var bundle = TmpDir();
        MakeBundle(bundle, ZeroSigNote());

        var result = Tools.RunVerifyD2(Args(("bundle_dir", bundle), ("allow_unverified", true)));

        Assert.Equal(17, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
        Assert.Equal("UNVERIFIED", result["status"]!.GetValue<string>());
    }

    [Fact]
    public void VerifyD2_PolicyLogvkeyWithoutLogSignature_Exit18()
    {
        var tmp = TmpDir();
        var logKeyId = Convert.ToHexStringLower(
            Crypto.DeriveKeyId("custom-log/v1", Crypto.PayloadTypeLog, PubW1));
        var policyJson = new JsonObject
        {
            ["logs"] = new JsonArray(new JsonObject
            {
                ["origin"] = "custom-log/v1",
                ["key_id"] = logKeyId,
                ["public_key"] = PubW1Hex,
            }),
        };
        var policyFile = Path.Combine(tmp, "policy.json");
        File.WriteAllText(policyFile, policyJson.ToJsonString());

        var bundle = Path.Combine(tmp, "bundle");
        MakeBundle(bundle, ZeroSigNote("custom-log/v1"));

        var result = Tools.RunVerifyD2(Args(("bundle_dir", bundle), ("policy_file", policyFile)));

        Assert.Equal(18, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void VerifyD2_OkWithWitnessKeys_Exit0()
    {
        var tmp = TmpDir();
        var keysDir = WriteKeysDir(Path.Combine(tmp, "keys"), ("w1", PubW1Hex), ("w2", PubW2Hex));
        var bundle = Path.Combine(tmp, "bundle");
        MakeBundle(bundle, ValidNote());

        var result = Tools.RunVerifyD2(Args(
            ("bundle_dir", bundle), ("witness_keys_dir", keysDir), ("allow_unverified", false)));

        Assert.Equal(0, result["exit_code"]!.GetValue<int>());
        Assert.True(result["ok"]!.GetValue<bool>());
        Assert.Equal("OK", result["status"]!.GetValue<string>());
    }

    [Fact]
    public void VerifyD2_KeysProvidedButNoneVerified_FailOpenGuard()
    {
        var tmp = TmpDir();
        var keysDir = WriteKeysDir(Path.Combine(tmp, "keys"), ("w1", PubW1Hex), ("w2", PubW2Hex));
        var bundle = Path.Combine(tmp, "bundle");
        MakeBundle(bundle, TamperedSigNote());

        var result = Tools.RunVerifyD2(Args(
            ("bundle_dir", bundle), ("witness_keys_dir", keysDir), ("allow_unverified", true)));

        Assert.Equal(17, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
        Assert.Equal("FAIL", result["status"]!.GetValue<string>());
    }

    [Fact]
    public void VerifyD2_ServerReceiptKeysDoNotBypassWitnessQuorum()
    {
        ServerConfig.Apply(new List<byte[]> { PubW1 }, null);
        var bundle = TmpDir();
        MakeBundle(bundle, ValidNote());

        var result = Tools.RunVerifyD2(Args(("bundle_dir", bundle)));

        Assert.Equal(17, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void VerifyD2_MissingBundleDir_Rejected()
    {
        Assert.Throws<ToolParamException>(() => Tools.RunVerifyD2(new JsonObject()));
    }

    [Fact]
    public void VerifyD2_UnreadableBundle_Exit3()
    {
        var result = Tools.RunVerifyD2(Args(
            ("bundle_dir", Path.Combine(TmpDir(), "does-not-exist"))));

        Assert.Equal(3, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    // ------------------------------------------------------------------
    // verify_evidence_pack — mandatory negative vectors + OK cases
    // ------------------------------------------------------------------

    [Fact]
    public void EvidencePack_FabricatedSeal_NeverOk()
    {
        var tmp = TmpDir();
        var pack = Path.Combine(tmp, "pack_fabricated");
        MakePack(pack, ValidManifestJson(), new JsonObject
        {
            ["alg"] = "Ed25519",
            ["kid"] = "0000000000000000",
            ["payloadSha256"] = new string('0', 64),
            ["publicKeyHex"] = PubW1Hex,
            ["signatureHex"] = new string('0', 128),
        });
        var keysDir = WriteKeysDir(Path.Combine(tmp, "keys"), ("w1", PubW1Hex));

        var result = Tools.RunVerifyEvidencePack(Args(
            ("pack_dir", pack), ("trust_keys_dir", keysDir), ("allow_unverified", false)));

        var exit = result["exit_code"]!.GetValue<int>();
        Assert.True(exit is 10 or 18, $"expected exit 10 or 18, got {exit}");
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void EvidencePack_TamperedManifest_Exit10()
    {
        var tmp = TmpDir();
        var pack = Path.Combine(tmp, "pack_tampered");
        var canon = MakePack(pack, ValidManifestJson(), null);
        var seal = SealFor(canon, PrivW1);
        File.WriteAllText(Path.Combine(pack, "retentionSeal.json"), seal.ToJsonString());

        // "art.9" -> "art.8": one byte changed after sealing.
        var pattern = Encoding.ASCII.GetBytes("art.9");
        var idx = IndexOfBytes(canon, pattern);
        Assert.True(idx >= 0);
        var tampered = canon.ToArray();
        tampered[idx + 4] = (byte)'8';
        File.WriteAllBytes(Path.Combine(pack, "manifest.json"), tampered);

        var keysDir = WriteKeysDir(Path.Combine(tmp, "keys"), ("w1", PubW1Hex));

        var result = Tools.RunVerifyEvidencePack(Args(
            ("pack_dir", pack), ("trust_keys_dir", keysDir), ("allow_unverified", false)));

        Assert.Equal(10, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void EvidencePack_WithoutTrustKeys_Exit18()
    {
        var tmp = TmpDir();
        var pack = Path.Combine(tmp, "pack_no_keys");
        var canon = MakePack(pack, ValidManifestJson(), null);
        var seal = SealFor(canon, PrivW1);
        File.WriteAllText(Path.Combine(pack, "retentionSeal.json"), seal.ToJsonString());

        var result = Tools.RunVerifyEvidencePack(Args(("pack_dir", pack), ("allow_unverified", false)));

        Assert.Equal(18, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void EvidencePack_AllowUnverifiedWithoutKeys_Unverified()
    {
        var tmp = TmpDir();
        var pack = Path.Combine(tmp, "pack_allow_unverified");
        MakePack(pack, ValidManifestJson(), null);

        var result = Tools.RunVerifyEvidencePack(Args(("pack_dir", pack), ("allow_unverified", true)));

        Assert.Equal("UNVERIFIED", result["status"]!.GetValue<string>());
        Assert.Equal(18, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void EvidencePack_ValidSeal_OkExit0()
    {
        var tmp = TmpDir();
        var pack = Path.Combine(tmp, "pack_ok");
        var canon = MakePack(pack, ValidManifestJson(), null);
        var seal = SealFor(canon, PrivW1);
        File.WriteAllText(Path.Combine(pack, "retentionSeal.json"), seal.ToJsonString());
        var keysDir = WriteKeysDir(Path.Combine(tmp, "keys"), ("w1", PubW1Hex));

        var result = Tools.RunVerifyEvidencePack(Args(
            ("pack_dir", pack), ("trust_keys_dir", keysDir), ("allow_unverified", false)));

        Assert.Equal(0, result["exit_code"]!.GetValue<int>());
        Assert.True(result["ok"]!.GetValue<bool>());
        Assert.Equal("OK", result["status"]!.GetValue<string>());
    }

    [Fact]
    public void EvidencePack_OkWithServerTrustedKeys()
    {
        var tmp = TmpDir();
        var pack = Path.Combine(tmp, "pack_server_keys");
        var canon = MakePack(pack, ValidManifestJson(), null);
        var seal = SealFor(canon, PrivW1);
        File.WriteAllText(Path.Combine(pack, "retentionSeal.json"), seal.ToJsonString());
        ServerConfig.Apply(new List<byte[]> { PubW1 }, null);

        var result = Tools.RunVerifyEvidencePack(Args(("pack_dir", pack)));

        Assert.Equal(0, result["exit_code"]!.GetValue<int>());
        Assert.True(result["ok"]!.GetValue<bool>());
    }

    [Fact]
    public void EvidencePack_MissingPackDir_Rejected()
    {
        Assert.Throws<ToolParamException>(() => Tools.RunVerifyEvidencePack(new JsonObject()));
    }

    [Fact]
    public void EvidencePack_MissingManifest_Exit3()
    {
        var empty = TmpDir();

        var result = Tools.RunVerifyEvidencePack(Args(("pack_dir", empty)));

        Assert.Equal(3, result["exit_code"]!.GetValue<int>());
        Assert.False(result["ok"]!.GetValue<bool>());
    }

    // ------------------------------------------------------------------
    // explain_verdict
    // ------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(17)]
    [InlineData(18)]
    public void ExplainVerdict_ExitCodes(int code)
    {
        var text = Tools.ExplainVerdict(Args(("exit_code", code)));
        Assert.Contains(code.ToString(), text);
    }

    [Fact]
    public void ExplainVerdict_StatusUnverified()
    {
        var text = Tools.ExplainVerdict(Args(("status", "UNVERIFIED")));
        Assert.Contains("UNVERIFIED", text);
    }

    [Fact]
    public void ExplainVerdict_StatusOk()
    {
        var text = Tools.ExplainVerdict(Args(("status", "OK")));
        Assert.Contains("OK", text);
    }

    [Fact]
    public void ExplainVerdict_RequiresInput()
    {
        Assert.Throws<ToolParamException>(() => Tools.ExplainVerdict(new JsonObject()));
    }

    // ------------------------------------------------------------------
    // Startup flags (--trusted-key / --trusted-policy / --parse-only)
    // ------------------------------------------------------------------

    [Fact]
    public void ParseServerFlags_Roundtrip()
    {
        var flags = ServerFlags.ParseServerArgs(
            ["--trusted-key", PubW1Hex, "--trusted-key=" + PubW2Hex, "--parse-only"]);

        Assert.Equal(2, flags.TrustedKeys.Count);
        Assert.True(flags.TrustedKeys[0].SequenceEqual(PubW1));
        Assert.True(flags.TrustedKeys[1].SequenceEqual(PubW2));
        Assert.True(flags.ParseOnly);
        Assert.Null(flags.TrustedPolicyPath);
    }

    [Fact]
    public void ParseServerFlags_RejectsInvalidKey()
    {
        Assert.Throws<ArgumentException>(
            () => ServerFlags.ParseServerArgs(["--trusted-key", "zzzz"]));
        Assert.Throws<ArgumentException>(
            () => ServerFlags.ParseServerArgs(["--trusted-key", new string('0', 64)])); // all-zero key
        Assert.Throws<ArgumentException>(
            () => ServerFlags.ParseServerArgs(["--trusted-key"])); // missing value
    }

    [Fact]
    public void ParseServerFlags_RejectsUnknownFlag()
    {
        Assert.Throws<ArgumentException>(() => ServerFlags.ParseServerArgs(["--nope"]));
    }

    [Fact]
    public void TrustedPolicyFlag_LoadsPolicy()
    {
        var tmp = TmpDir();
        var policyFile = Path.Combine(tmp, "policy.json");
        File.WriteAllText(policyFile,
            JsonSerializer.Serialize(new { receipt_keys = new[] { PubW1Hex } }));

        var flags = ServerFlags.ParseServerArgs(["--trusted-policy", policyFile]);
        ServerConfig.Apply(flags.TrustedKeys, PolicyLoader.Load(flags.TrustedPolicyPath!));

        var sources = PolicySourcesBuilder.Build();

        Assert.True(sources.KeysProvided);
        Assert.Contains(sources.TrustedReceiptKeys, k => k.SequenceEqual(PubW1));
    }

    // ------------------------------------------------------------------
    // JSON-RPC 2.0 protocol layer
    // ------------------------------------------------------------------

    [Fact]
    public void Protocol_Initialize()
    {
        var resp = Parse(Rpc("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"""));

        Assert.Equal(1, resp["id"]!.GetValue<int>());
        Assert.Equal("2024-11-05", resp["result"]!["protocolVersion"]!.GetValue<string>());
        Assert.Equal("{\"tools\":{}}", resp["result"]!["capabilities"]!.ToJsonString());
        Assert.Equal("zerotrust-d2-mcp", resp["result"]!["serverInfo"]!["name"]!.GetValue<string>());
        Assert.Equal("0.1.0", resp["result"]!["serverInfo"]!["version"]!.GetValue<string>());
    }

    [Fact]
    public void Protocol_InitializedNotification_NoResponse()
    {
        Assert.Null(JsonRpc.HandleRequest("""{"jsonrpc":"2.0","method":"notifications/initialized"}"""));
        Assert.Null(JsonRpc.HandleRequest("""{"jsonrpc":"2.0","method":"initialized"}"""));
    }

    [Fact]
    public void Protocol_Ping()
    {
        var resp = Parse(Rpc("""{"jsonrpc":"2.0","id":2,"method":"ping"}"""));

        Assert.Equal("{}", resp["result"]!.ToJsonString());
    }

    [Fact]
    public void Protocol_ToolsList()
    {
        var resp = Parse(Rpc("""{"jsonrpc":"2.0","id":3,"method":"tools/list"}"""));
        var tools = resp["result"]!["tools"]!.AsArray();

        Assert.Equal(3, tools.Count);
        Assert.Equal("verify_d2", tools[0]!["name"]!.GetValue<string>());
        Assert.Equal("verify_evidence_pack", tools[1]!["name"]!.GetValue<string>());
        Assert.Equal("explain_verdict", tools[2]!["name"]!.GetValue<string>());
        foreach (var tool in tools)
        {
            Assert.Equal("object", tool!["inputSchema"]!["type"]!.GetValue<string>());
            Assert.False(string.IsNullOrEmpty(tool["description"]!.GetValue<string>()));
        }
    }

    [Fact]
    public void Protocol_UnknownMethod()
    {
        var resp = Parse(Rpc("""{"jsonrpc":"2.0","id":4,"method":"no/such/method"}"""));

        Assert.Equal(-32601, resp["error"]!["code"]!.GetValue<int>());
    }

    [Fact]
    public void Protocol_InvalidJson()
    {
        var resp = Parse(Rpc("this is not json"));

        Assert.Equal(-32700, resp["error"]!["code"]!.GetValue<int>());
    }

    [Fact]
    public void Protocol_InvalidRequest()
    {
        // missing jsonrpc
        var resp = Parse(Rpc("""{"id":5,"method":"initialize"}"""));

        Assert.Equal(-32600, resp["error"]!["code"]!.GetValue<int>());
    }

    [Fact]
    public void Protocol_ToolsCallVerifyD2FailClosed()
    {
        var bundle = TmpDir();
        MakeBundle(bundle, ZeroSigNote());

        var resp = Parse(Rpc(new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = 6,
            ["method"] = "tools/call",
            ["params"] = new JsonObject
            {
                ["name"] = "verify_d2",
                ["arguments"] = new JsonObject { ["bundle_dir"] = bundle },
            },
        }.ToJsonString()));

        Assert.Equal(6, resp["id"]!.GetValue<int>());
        Assert.False(resp["result"]!["isError"]!.GetValue<bool>());
        Assert.Equal("text", resp["result"]!["content"]![0]!["type"]!.GetValue<string>());
        var payload = JsonNode.Parse(resp["result"]!["content"]![0]!["text"]!.GetValue<string>());
        Assert.False(payload!["ok"]!.GetValue<bool>());
        Assert.Equal(17, payload["exit_code"]!.GetValue<int>());
    }

    [Fact]
    public void Protocol_ToolsCallUnknownTool()
    {
        var resp = Parse(Rpc(new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = 7,
            ["method"] = "tools/call",
            ["params"] = new JsonObject { ["name"] = "nope" },
        }.ToJsonString()));

        Assert.Equal(-32601, resp["error"]!["code"]!.GetValue<int>());
    }

    [Fact]
    public void Protocol_ToolsCallMissingRequiredParam()
    {
        var resp = Parse(Rpc(new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = 8,
            ["method"] = "tools/call",
            ["params"] = new JsonObject
            {
                ["name"] = "verify_d2",
                ["arguments"] = new JsonObject(),
            },
        }.ToJsonString()));

        Assert.True(resp["result"]!["isError"]!.GetValue<bool>());
    }

    [Fact]
    public void Protocol_ToolsCallExplainVerdict()
    {
        var resp = Parse(Rpc(new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = 9,
            ["method"] = "tools/call",
            ["params"] = new JsonObject
            {
                ["name"] = "explain_verdict",
                ["arguments"] = new JsonObject { ["exit_code"] = 17 },
            },
        }.ToJsonString()));

        Assert.False(resp["result"]!["isError"]!.GetValue<bool>());
        Assert.Contains("17", resp["result"]!["content"]![0]!["text"]!.GetValue<string>());
    }

    [Fact]
    public void Serve_EndToEnd()
    {
        var input = new StringReader(
            """
            {"jsonrpc":"2.0","id":1,"method":"ping"}
            {"jsonrpc":"2.0","method":"notifications/initialized"}

            bad json
            """);
        var output = new StringWriter();

        JsonRpc.Serve(input, output);

        var lines = output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length); // ping result + parse error; notification silenced
        Assert.Equal("{}", JsonNode.Parse(lines[0])!["result"]!.ToJsonString());
        Assert.Equal(-32700, JsonNode.Parse(lines[1])!["error"]!["code"]!.GetValue<int>());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static JsonObject Args(params (string Key, JsonNode? Value)[] kv)
    {
        var o = new JsonObject();
        foreach (var (key, value) in kv)
            o[key] = value;
        return o;
    }

    private static string Rpc(string line) =>
        JsonRpc.HandleRequest(line) ?? throw new InvalidOperationException("expected a response");

    private static JsonNode Parse(string json) =>
        JsonNode.Parse(json) ?? throw new InvalidOperationException("empty response");

    private static int IndexOfBytes(byte[] haystack, byte[] needle)
    {
        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }
            if (match)
                return i;
        }
        return -1;
    }
}
