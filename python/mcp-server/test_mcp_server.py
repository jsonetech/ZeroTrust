"""Tests for the ZeroTrust D2/C2SP MCP stdio server (Python).

Covers the 5 mandatory negative vectors, the OK case, explain_verdict, the
fail-closed trust rules, the JSON-RPC protocol layer, and the startup flag
parsing. Real Ed25519 signatures are generated with the `cryptography`
package, following the same approach as python/tests/ and mirroring the
TypeScript reference tests (typescript/mcp-server/src/index.test.ts).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
from pathlib import Path

import pytest

# Make the MCP server module (main.py, living in this directory) importable
# regardless of where pytest was invoked from.
SERVER_DIR = Path(__file__).resolve().parent
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import main as mcp_server  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

from d2note import (  # noqa: E402
    EM_DASH,
    PAYLOAD_TYPE_ED25519,
    PAYLOAD_TYPE_LOG,
    RECEIPT_V12_DOMAIN,
    derive_key_id,
)
from d2note.crypto import build_cosignature_message  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers (same deterministic-key approach as the TypeScript tests)
# ---------------------------------------------------------------------------

VALID_ROOT = "0123456789abcdef" * 4
ROOT_B64 = base64.b64encode(bytes.fromhex(VALID_ROOT)).decode("ascii")
ORIGIN = "zt-checkpoint-log/v1"

PRIV_W1 = hashlib.sha256(b"test-witness-w1").digest()
PRIV_W2 = hashlib.sha256(b"test-witness-w2").digest()


def _pub_bytes(priv: bytes) -> bytes:
    return (
        Ed25519PrivateKey.from_private_bytes(priv)
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )


PUB_W1 = _pub_bytes(PRIV_W1)
PUB_W2 = _pub_bytes(PRIV_W2)
PUB_W1_HEX = PUB_W1.hex()
PUB_W2_HEX = PUB_W2.hex()


def canonical_text(origin: str) -> bytes:
    return f"{origin}\n3\n{ROOT_B64}\n".encode("utf-8")


def cosig_line(wid: str, priv: bytes, canonical: bytes, ts: int = 1700000000) -> str:
    """Real Ed25519 cosignature: keyId[4] || ts[8] || sig[64] = 76 bytes."""
    pub = _pub_bytes(priv)
    key_id = derive_key_id(wid, PAYLOAD_TYPE_ED25519, pub)
    msg = build_cosignature_message(ts, canonical)
    sig = Ed25519PrivateKey.from_private_bytes(priv).sign(msg)
    payload = key_id + ts.to_bytes(8, "big") + sig
    assert len(payload) == 76
    return f"{EM_DASH} {wid} {base64.b64encode(payload).decode('ascii')}"


def valid_note(origin: str = ORIGIN) -> str:
    """D2 note with two real Ed25519 cosignatures."""
    canon = canonical_text(origin)
    return (
        f"{origin}\n3\n{ROOT_B64}\n\n"
        f"{cosig_line('w1', PRIV_W1, canon)}\n"
        f"{cosig_line('w2', PRIV_W2, canon)}\n"
    )


def zero_sig_note(origin: str = ORIGIN) -> str:
    """Parseable note with 76-byte all-zero cosignatures (never verifiable)."""
    payload64 = base64.b64encode(b"\x00" * 76).decode("ascii")
    return f"{origin}\n3\n{ROOT_B64}\n\n{EM_DASH} w1 {payload64}\n{EM_DASH} w2 {payload64}\n"


def tampered_sig_note(origin: str = ORIGIN) -> str:
    """Cosignatures with real key_ids and timestamps but corrupted signatures:
    verification fails without a key_id mismatch (exercises the A3 fail-open
    guard instead of the SEC2 crypto error)."""
    lines = []
    for wid, priv in (("w1", PRIV_W1), ("w2", PRIV_W2)):
        pub = _pub_bytes(priv)
        key_id = derive_key_id(wid, PAYLOAD_TYPE_ED25519, pub)
        msg = build_cosignature_message(1700000000, canonical_text(origin))
        sig = bytearray(Ed25519PrivateKey.from_private_bytes(priv).sign(msg))
        sig[0] ^= 0xFF  # corrupt the signature only; key_id and ts stay intact
        payload = key_id + (1700000000).to_bytes(8, "big") + bytes(sig)
        assert len(payload) == 76
        lines.append(f"{EM_DASH} {wid} {base64.b64encode(payload).decode('ascii')}")
    return f"{origin}\n3\n{ROOT_B64}\n\n" + "\n".join(lines) + "\n"


def make_bundle(dir_path: Path, note: str) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    (dir_path / "checkpoint.json").write_text(
        json.dumps({"root": VALID_ROOT, "tree_size": 3, "leaf_index": 0}), encoding="utf-8"
    )
    (dir_path / "root.bin").write_bytes(bytes.fromhex(VALID_ROOT))
    (dir_path / "checkpoint.note").write_text(note, encoding="utf-8")


def valid_manifest() -> dict:
    return {
        "schemaVersion": "1.0",
        "system": {
            "systemId": "test-system",
            "version": "1.0",
            "name": "Test System",
            "role": "provider",
            "riskTier": "minimal",
            "retentionClass": "six_months",
        },
        "retention": {
            "systemId": "test-system",
            "retentionClass": "six_months",
            "minRetainUntilUnix": 2000000000,
        },
        "retentionSealReceiptId": "seal-1",
        "complianceArticles": ["art.9"],
        "envelopes": [],
        "testReports": [],
        "exportedAtUnix": 1700000000,
    }


def seal_for(manifest_canon: bytes, priv: bytes) -> dict:
    """Real Ed25519 retention seal over the canonical manifest bytes."""
    pub = _pub_bytes(priv)
    kid = hashlib.sha256(pub).hexdigest()[:16]
    sig = Ed25519PrivateKey.from_private_bytes(priv).sign(RECEIPT_V12_DOMAIN + manifest_canon)
    return {
        "receiptId": "seal-1",
        "alg": "Ed25519",
        "kid": kid,
        "payloadSha256": hashlib.sha256(manifest_canon).hexdigest(),
        "publicKeyHex": pub.hex(),
        "signatureHex": sig.hex(),
    }


def make_pack(pack_dir: Path, manifest: dict, seal: dict | None) -> bytes:
    """Write an evidence pack directory; returns the canonical manifest bytes."""
    pack_dir.mkdir(parents=True, exist_ok=True)
    canon = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
    (pack_dir / "manifest.json").write_bytes(canon)
    if seal is not None:
        (pack_dir / "retentionSeal.json").write_text(json.dumps(seal), encoding="utf-8")
    return canon


def write_keys_dir(dir_path: Path, keys: dict[str, str]) -> Path:
    dir_path.mkdir(parents=True, exist_ok=True)
    for name, hex_key in keys.items():
        (dir_path / f"{name}.hex").write_text(hex_key, encoding="utf-8")
    return dir_path


@pytest.fixture(autouse=True)
def _clean_server_config():
    """Every test starts from a server with no trust anchors configured."""
    mcp_server.reset_server_config()
    yield
    mcp_server.reset_server_config()


# ---------------------------------------------------------------------------
# verify_d2 — mandatory negative vectors + OK case
# ---------------------------------------------------------------------------


def test_verify_d2_no_trusted_keys_fails_exit17(tmp_path):
    """Vector 1: no trusted keys + note with cosignatures -> exit 17 (never 0)."""
    bundle = tmp_path / "bundle"
    make_bundle(bundle, zero_sig_note())
    result = mcp_server.run_verify_d2({"bundle_dir": str(bundle), "allow_unverified": False})
    assert result["exit_code"] == 17
    assert result["ok"] is False
    assert result["status"] == "FAIL"


def test_verify_d2_allow_unverified_without_keys_is_unverified_exit17(tmp_path):
    """Vector 2: allow_unverified without trusted keys -> UNVERIFIED, exit 17."""
    bundle = tmp_path / "bundle"
    make_bundle(bundle, zero_sig_note())
    result = mcp_server.run_verify_d2({"bundle_dir": str(bundle), "allow_unverified": True})
    assert result["exit_code"] == 17
    assert result["ok"] is False
    assert result["status"] == "UNVERIFIED"


def test_verify_d2_policy_logvkey_without_log_signature_exit18(tmp_path):
    """Vector 3: policy declares LogVkey for origin but the note lacks the log
    signature -> exit 18 (policy violation)."""
    log_key_id = derive_key_id("custom-log/v1", PAYLOAD_TYPE_LOG, PUB_W1).hex()
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "logs": [
                    {"origin": "custom-log/v1", "key_id": log_key_id, "public_key": PUB_W1_HEX}
                ]
            }
        ),
        encoding="utf-8",
    )
    bundle = tmp_path / "bundle"
    make_bundle(bundle, zero_sig_note("custom-log/v1"))
    result = mcp_server.run_verify_d2({"bundle_dir": str(bundle), "policy_file": str(policy_file)})
    assert result["exit_code"] == 18
    assert result["ok"] is False


def test_verify_d2_ok_with_witness_keys_exit0(tmp_path):
    """Vector 6 (OK case): real cosignatures + matching witness keys -> 0."""
    keys_dir = write_keys_dir(tmp_path / "keys", {"w1": PUB_W1_HEX, "w2": PUB_W2_HEX})
    bundle = tmp_path / "bundle"
    make_bundle(bundle, valid_note())
    result = mcp_server.run_verify_d2(
        {"bundle_dir": str(bundle), "witness_keys_dir": str(keys_dir), "allow_unverified": False}
    )
    assert result["exit_code"] == 0
    assert result["ok"] is True
    assert result["status"] == "OK"


def test_verify_d2_keys_provided_but_none_verified_fail_open_guard(tmp_path):
    """Security fix A3: keys provided but no cosignature verifies -> FAIL 17,
    even with allow_unverified=True (fail-open is impossible)."""
    keys_dir = write_keys_dir(tmp_path / "keys", {"w1": PUB_W1_HEX, "w2": PUB_W2_HEX})
    bundle = tmp_path / "bundle"
    make_bundle(bundle, tampered_sig_note())
    result = mcp_server.run_verify_d2(
        {"bundle_dir": str(bundle), "witness_keys_dir": str(keys_dir), "allow_unverified": True}
    )
    assert result["exit_code"] == 17
    assert result["ok"] is False
    assert result["status"] == "FAIL"


def test_verify_d2_server_receipt_keys_do_not_bypass_witness_quorum(tmp_path):
    """Server --trusted-key anchors are receipt keys, not cosignature witnesses:
    they alone can never make verify_d2 return OK/0."""
    mcp_server.SERVER.trusted_keys.append(PUB_W1)
    bundle = tmp_path / "bundle"
    make_bundle(bundle, valid_note())
    result = mcp_server.run_verify_d2({"bundle_dir": str(bundle)})
    assert result["exit_code"] == 17
    assert result["ok"] is False


def test_verify_d2_missing_bundle_dir_rejected():
    with pytest.raises(mcp_server.ToolParamError):
        mcp_server.run_verify_d2({})


def test_verify_d2_unreadable_bundle_exit3(tmp_path):
    result = mcp_server.run_verify_d2({"bundle_dir": str(tmp_path / "does-not-exist")})
    assert result["exit_code"] == 3
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# verify_evidence_pack — mandatory negative vectors + OK cases
# ---------------------------------------------------------------------------


def test_evidence_pack_fabricated_seal_never_ok(tmp_path):
    """Vector 4: fabricated evidence pack (no real signatures) -> exit 10 or 18,
    never 0."""
    pack = tmp_path / "pack_fabricated"
    make_pack(
        pack,
        valid_manifest(),
        {
            "alg": "Ed25519",
            "kid": "0000000000000000",
            "payloadSha256": "00" * 32,
            "publicKeyHex": PUB_W1_HEX,
            "signatureHex": "00" * 64,
        },
    )
    keys_dir = write_keys_dir(tmp_path / "keys", {"w1": PUB_W1_HEX})
    result = mcp_server.run_verify_evidence_pack(
        {"pack_dir": str(pack), "trust_keys_dir": str(keys_dir), "allow_unverified": False}
    )
    assert result["exit_code"] in (10, 18)
    assert result["exit_code"] != 0
    assert result["ok"] is False


def test_evidence_pack_tampered_manifest_exit10(tmp_path):
    """Vector 5: one byte of the sealed manifest modified after sealing -> 10."""
    pack = tmp_path / "pack_tampered"
    canon = make_pack(pack, valid_manifest(), None)
    seal = seal_for(canon, PRIV_W1)
    (pack / "retentionSeal.json").write_text(json.dumps(seal), encoding="utf-8")
    tampered = bytearray(canon)
    idx = tampered.find(b"art.9")
    assert idx >= 0
    tampered[idx + 4] = ord("8")  # "art.9" -> "art.8": one byte changed
    (pack / "manifest.json").write_bytes(bytes(tampered))
    keys_dir = write_keys_dir(tmp_path / "keys", {"w1": PUB_W1_HEX})
    result = mcp_server.run_verify_evidence_pack(
        {"pack_dir": str(pack), "trust_keys_dir": str(keys_dir), "allow_unverified": False}
    )
    assert result["exit_code"] == 10
    assert result["ok"] is False


def test_evidence_pack_without_trust_keys_exit18(tmp_path):
    """Fail-closed: seal present but no trust keys anywhere -> exit 18."""
    pack = tmp_path / "pack_no_keys"
    canon = make_pack(pack, valid_manifest(), None)
    seal = seal_for(canon, PRIV_W1)
    (pack / "retentionSeal.json").write_text(json.dumps(seal), encoding="utf-8")
    result = mcp_server.run_verify_evidence_pack({"pack_dir": str(pack), "allow_unverified": False})
    assert result["exit_code"] == 18
    assert result["ok"] is False


def test_evidence_pack_allow_unverified_without_keys_unverified(tmp_path):
    """allow_unverified without trust keys -> UNVERIFIED, never OK/0."""
    pack = tmp_path / "pack_allow_unverified"
    make_pack(pack, valid_manifest(), None)
    result = mcp_server.run_verify_evidence_pack(
        {"pack_dir": str(pack), "allow_unverified": True}
    )
    assert result["status"] == "UNVERIFIED"
    assert result["exit_code"] == 18
    assert result["ok"] is False


def test_evidence_pack_valid_seal_ok_exit0(tmp_path):
    """OK case: real retention seal + matching trust keys dir -> exit 0."""
    pack = tmp_path / "pack_ok"
    canon = make_pack(pack, valid_manifest(), None)
    seal = seal_for(canon, PRIV_W1)
    (pack / "retentionSeal.json").write_text(json.dumps(seal), encoding="utf-8")
    keys_dir = write_keys_dir(tmp_path / "keys", {"w1": PUB_W1_HEX})
    result = mcp_server.run_verify_evidence_pack(
        {"pack_dir": str(pack), "trust_keys_dir": str(keys_dir), "allow_unverified": False}
    )
    assert result["exit_code"] == 0
    assert result["ok"] is True
    assert result["status"] == "OK"


def test_evidence_pack_ok_with_server_trusted_keys(tmp_path):
    """Server-side --trusted-key anchors authenticate the seal without any
    per-call trust source."""
    pack = tmp_path / "pack_server_keys"
    canon = make_pack(pack, valid_manifest(), None)
    seal = seal_for(canon, PRIV_W1)
    (pack / "retentionSeal.json").write_text(json.dumps(seal), encoding="utf-8")
    mcp_server.SERVER.trusted_keys.append(PUB_W1)
    result = mcp_server.run_verify_evidence_pack({"pack_dir": str(pack)})
    assert result["exit_code"] == 0
    assert result["ok"] is True


def test_evidence_pack_missing_pack_dir_rejected():
    with pytest.raises(mcp_server.ToolParamError):
        mcp_server.run_verify_evidence_pack({})


def test_evidence_pack_missing_manifest_exit3(tmp_path):
    empty = tmp_path / "empty_pack"
    empty.mkdir()
    result = mcp_server.run_verify_evidence_pack({"pack_dir": str(empty)})
    assert result["exit_code"] == 3
    assert result["ok"] is False


# ---------------------------------------------------------------------------
# explain_verdict
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("code", [0, 10, 17, 18])
def test_explain_verdict_exit_codes(code):
    text = mcp_server.explain_verdict({"exit_code": code})
    assert isinstance(text, str)
    assert str(code) in text


def test_explain_verdict_status_unverified():
    text = mcp_server.explain_verdict({"status": "UNVERIFIED"})
    assert "UNVERIFIED" in text


def test_explain_verdict_status_ok():
    text = mcp_server.explain_verdict({"status": "OK"})
    assert "OK" in text


def test_explain_verdict_requires_input():
    with pytest.raises(mcp_server.ToolParamError):
        mcp_server.explain_verdict({})


# ---------------------------------------------------------------------------
# Startup flags (--trusted-key / --trusted-policy / --parse-only)
# ---------------------------------------------------------------------------


def test_parse_server_flags_roundtrip():
    flags = mcp_server.parse_server_args(
        ["--trusted-key", PUB_W1_HEX, "--trusted-key=" + PUB_W2_HEX, "--parse-only"]
    )
    assert flags.trusted_keys == [PUB_W1, PUB_W2]
    assert flags.parse_only is True
    assert flags.trusted_policy_path is None


def test_parse_server_flags_rejects_invalid_key():
    with pytest.raises(ValueError):
        mcp_server.parse_server_args(["--trusted-key", "zzzz"])
    with pytest.raises(ValueError):
        mcp_server.parse_server_args(["--trusted-key", "00" * 32])  # all-zero key
    with pytest.raises(ValueError):
        mcp_server.parse_server_args(["--trusted-key"])  # missing value


def test_parse_server_flags_rejects_unknown_flag():
    with pytest.raises(ValueError):
        mcp_server.parse_server_args(["--nope"])


def test_trusted_policy_flag_loads_policy(tmp_path):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps({"receipt_keys": [PUB_W1_HEX]}), encoding="utf-8"
    )
    flags = mcp_server.parse_server_args(["--trusted-policy", str(policy_file)])
    mcp_server.apply_server_config(flags.trusted_keys, None, None)
    trusted_policy = mcp_server.load_policy(flags.trusted_policy_path)
    mcp_server.apply_server_config(flags.trusted_keys, trusted_policy, flags.trusted_policy_path)
    policy, trusted_keys, keys_provided = mcp_server.build_policy_from_sources()
    assert keys_provided is True
    assert PUB_W1 in trusted_keys


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 protocol layer
# ---------------------------------------------------------------------------


def _rpc(line: str):
    return mcp_server.handle_request(line)


def test_protocol_initialize():
    resp = json.loads(_rpc('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'))
    assert resp["id"] == 1
    assert resp["result"]["protocolVersion"] == "2024-11-05"
    assert resp["result"]["capabilities"] == {"tools": {}}
    assert resp["result"]["serverInfo"]["name"] == "zerotrust-d2-mcp"
    assert resp["result"]["serverInfo"]["version"] == "0.1.0"


def test_protocol_initialized_notification_no_response():
    assert _rpc('{"jsonrpc":"2.0","method":"notifications/initialized"}') is None
    assert _rpc('{"jsonrpc":"2.0","method":"initialized"}') is None


def test_protocol_ping():
    resp = json.loads(_rpc('{"jsonrpc":"2.0","id":2,"method":"ping"}'))
    assert resp["result"] == {}


def test_protocol_tools_list():
    resp = json.loads(_rpc('{"jsonrpc":"2.0","id":3,"method":"tools/list"}'))
    tools = resp["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "verify_d2",
        "verify_evidence_pack",
        "explain_verdict",
    ]
    for tool in tools:
        assert tool["inputSchema"]["type"] == "object"
        assert tool["description"]


def test_protocol_unknown_method():
    resp = json.loads(_rpc('{"jsonrpc":"2.0","id":4,"method":"no/such/method"}'))
    assert resp["error"]["code"] == -32601


def test_protocol_invalid_json():
    resp = json.loads(_rpc("this is not json"))
    assert resp["error"]["code"] == -32700


def test_protocol_invalid_request():
    resp = json.loads(_rpc('{"id":5,"method":"initialize"}'))  # missing jsonrpc
    assert resp["error"]["code"] == -32600


def test_protocol_tools_call_verify_d2_fail_closed(tmp_path):
    """Full JSON-RPC path: without trusted keys the tool returns exit 17."""
    bundle = tmp_path / "bundle"
    make_bundle(bundle, zero_sig_note())
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "verify_d2", "arguments": {"bundle_dir": str(bundle)}},
        }
    )
    resp = json.loads(_rpc(req))
    assert resp["id"] == 6
    assert resp["result"]["isError"] is False
    content = resp["result"]["content"]
    assert content[0]["type"] == "text"
    payload = json.loads(content[0]["text"])
    assert payload["ok"] is False
    assert payload["exit_code"] == 17


def test_protocol_tools_call_unknown_tool():
    req = json.dumps(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nope"}}
    )
    resp = json.loads(_rpc(req))
    assert resp["error"]["code"] == -32601


def test_protocol_tools_call_missing_required_param():
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "verify_d2", "arguments": {}},
        }
    )
    resp = json.loads(_rpc(req))
    assert resp["result"]["isError"] is True


def test_protocol_tools_call_explain_verdict():
    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "explain_verdict", "arguments": {"exit_code": 17}},
        }
    )
    resp = json.loads(_rpc(req))
    assert resp["result"]["isError"] is False
    assert "17" in resp["result"]["content"][0]["text"]


def test_serve_end_to_end():
    stdin = io.StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        "\n"
        "bad json\n"
    )
    stdout = io.StringIO()
    mcp_server.serve(stdin=stdin, stdout=stdout)
    lines = stdout.getvalue().splitlines()
    assert len(lines) == 2  # ping result + parse error; notification silenced
    assert json.loads(lines[0])["result"] == {}
    assert json.loads(lines[1])["error"]["code"] == -32700
