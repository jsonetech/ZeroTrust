"""MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.

Exposes three read-only tools:
  * verify_d2            - offline verification of a checkpoint bundle
  * verify_evidence_pack - evidence pack verification with Ed25519 retention seal
  * explain_verdict      - human-readable explanation of an exit code or status

Security (fail-closed):
  Trust anchors are configured only through server startup flags
  (--trusted-key, --trusted-policy); the model can never inject keys through
  tool arguments. Without trusted keys, verify_d2 and verify_evidence_pack
  return UNVERIFIED/FAIL with a non-zero exit code, never OK/0.

The protocol layer uses only the Python standard library; all cryptographic
verification is delegated to the existing `d2note` library.

Run:
    python main.py [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]

Protocol: line-delimited JSON-RPC 2.0 on stdin/stdout, logs on stderr only.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from d2note import (
    EXIT_CRYPTO,
    EXIT_FORMAT,
    EXIT_OK,
    EXIT_POLICY,
    EXIT_QUORUM,
    EXIT_READ,
    EXIT_USAGE,
    Policy,
    classify_error,
    load_policy,
    merge_witness_keys,
    parse_evidence_pack_document,
    parse_note_d2,
    process_signatures,
    read_witness_keys_dir,
    split_note_lines,
    validate_leaf_index,
    verify_evidence_pack_strict,
    verify_quorum,
    verify_root_against_json,
)
from d2note.bundle import verify_bundle_artifacts
from d2note.crypto import is_zero_key

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "zerotrust-d2-mcp"
SERVER_VERSION = "0.1.0"

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")

USAGE = """usage: python main.py [--trusted-key HEX]... [--trusted-policy PATH] [--parse-only]

MCP stdio server (JSON-RPC 2.0) for ZeroTrust D2/C2SP offline verification.

Flags:
  --trusted-key HEX      Trusted Ed25519 public key (64 hex chars, 32 bytes,
                         non-zero). Repeatable.
  --trusted-policy PATH  Trusted JSON policy file (receipt_keys, logs,
                         witnesses).
  --parse-only           Parse flags and exit 0 (self-test).
  -h, --help             Show this help and exit.

Security (fail-closed):
  Without trusted keys or --trusted-policy, verify_d2 and verify_evidence_pack
  return UNVERIFIED/FAIL (exit 17/18), never OK/0. Trusted keys are configured
  only via server startup flags, never injected from the model.
"""


class ToolParamError(ValueError):
    """A tool was called with invalid or missing arguments."""


class UnknownToolError(LookupError):
    """tools/call referenced an unregistered tool."""


# ---------------------------------------------------------------------------
# Server-side trust configuration (startup flags only, never tool args)
# ---------------------------------------------------------------------------


@dataclass
class ServerConfig:
    """Trust anchors configured at server startup."""

    trusted_keys: list[bytes] = field(default_factory=list)
    trusted_policy: Policy | None = None
    trusted_policy_path: str | None = None


SERVER = ServerConfig()


def reset_server_config() -> None:
    """Reset server-side trust anchors (used by tests)."""
    SERVER.trusted_keys = []
    SERVER.trusted_policy = None
    SERVER.trusted_policy_path = None


def apply_server_config(
    trusted_keys: list[bytes],
    trusted_policy: Policy | None,
    trusted_policy_path: str | None,
) -> None:
    SERVER.trusted_keys = list(trusted_keys)
    SERVER.trusted_policy = trusted_policy
    SERVER.trusted_policy_path = trusted_policy_path


@dataclass
class ParsedFlags:
    trusted_keys: list[bytes] = field(default_factory=list)
    trusted_policy_path: str | None = None
    parse_only: bool = False
    help_requested: bool = False


def _flag_value(argv: list[str], i: int, arg: str, prefix: str, what: str) -> tuple[str, int]:
    """Resolve `--flag VALUE` and `--flag=VALUE` forms; returns (value, next_i)."""
    if arg.startswith(prefix + "="):
        return arg[len(prefix) + 1 :], i
    if i + 1 >= len(argv):
        raise ValueError(f"{prefix} requires {what}")
    return argv[i + 1], i + 1


def parse_server_args(argv: list[str]) -> ParsedFlags:
    """Parse server startup flags. Raises ValueError on invalid input."""
    flags = ParsedFlags()
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--trusted-key" or arg.startswith("--trusted-key="):
            raw, i = _flag_value(argv, i, arg, "--trusted-key", "a 64-hex Ed25519 public key")
            raw = raw.strip()
            if not _HEX64_RE.fullmatch(raw):
                raise ValueError(
                    f"invalid --trusted-key {raw!r} (must be 64 hex chars, 32 bytes, non-zero)"
                )
            key = bytes.fromhex(raw)
            if is_zero_key(key):
                raise ValueError(f"invalid --trusted-key {raw!r} (must be non-zero)")
            flags.trusted_keys.append(key)
        elif arg == "--trusted-policy" or arg.startswith("--trusted-policy="):
            path, i = _flag_value(argv, i, arg, "--trusted-policy", "a file path")
            if not path:
                raise ValueError("--trusted-policy requires a file path")
            flags.trusted_policy_path = path
        elif arg == "--parse-only":
            flags.parse_only = True
        elif arg in ("-h", "--help"):
            flags.help_requested = True
        else:
            raise ValueError(f"unknown flag: {arg}")
        i += 1
    return flags


# ---------------------------------------------------------------------------
# Policy assembly: server trusted keys + optional per-call sources
# ---------------------------------------------------------------------------


def build_policy_from_sources(
    policy_file: str | None = None,
    witness_keys_dir: str | None = None,
    trust_keys_dir: str | None = None,
) -> tuple[Policy, list[bytes], bool]:
    """Merge server-side trust anchors with optional per-call sources.

    Mirrors the Go buildPolicyFromSources: the server trusted policy plus the
    server --trusted-key flags form the baseline; a per-call policy_file
    (verify_d2 / verify_evidence_pack), witness_keys_dir (verify_d2) or
    trust_keys_dir (verify_evidence_pack) may add more anchors. Invalid or
    unreadable per-call sources are ignored so the server anchors still apply
    (fail-closed is preserved: ignoring sources can never produce OK/0).

    Returns (policy, trusted_receipt_keys, keys_provided).
    """
    policy = Policy()
    if SERVER.trusted_policy is not None:
        policy.log_vkeys = list(SERVER.trusted_policy.log_vkeys)
        policy.witnesses = list(SERVER.trusted_policy.witnesses)
        policy.receipt_keys = list(SERVER.trusted_policy.receipt_keys)
    seen: set[str] = {k.hex() for k in policy.receipt_keys}
    for key in SERVER.trusted_keys:
        if key.hex() not in seen:
            seen.add(key.hex())
            policy.receipt_keys.append(key)

    if policy_file:
        try:
            loaded = load_policy(policy_file)
        except Exception:
            loaded = None
        if loaded is not None:
            policy.log_vkeys.extend(loaded.log_vkeys)
            policy.witnesses.extend(loaded.witnesses)
            for rk in loaded.receipt_keys:
                if rk.hex() not in seen:
                    seen.add(rk.hex())
                    policy.receipt_keys.append(rk)

    if witness_keys_dir:
        try:
            keys = read_witness_keys_dir(witness_keys_dir)
            policy = merge_witness_keys(policy, keys)
        except Exception:
            pass

    if trust_keys_dir:
        try:
            keys = read_witness_keys_dir(trust_keys_dir)
            policy = merge_witness_keys(policy, keys)
        except Exception:
            pass

    trusted_keys = policy.trusted_receipt_keys()
    keys_provided = bool(trusted_keys or policy.log_vkeys or policy.witnesses)
    return policy, trusted_keys, keys_provided


# ---------------------------------------------------------------------------
# verify_d2 tool
# ---------------------------------------------------------------------------


def _fail_result(exit_code: int, message: str) -> dict:
    details = {
        "ok": False,
        "status": "FAIL",
        "exit_code": exit_code,
        "cosignatures": 0,
        "verified": 0,
        "message": message,
    }
    return {
        "ok": False,
        "status": "FAIL",
        "exit_code": exit_code,
        "message": message,
        "details": details,
    }


def run_verify_d2(params: dict) -> dict:
    """Offline D2/C2SP verification over a checkpoint bundle.

    Fail-closed: without trusted keys the result is FAIL/UNVERIFIED with a
    non-zero exit code, never ok=true / exit_code 0.
    """
    bundle_dir = params.get("bundle_dir")
    witness_keys_dir = params.get("witness_keys_dir")
    policy_file = params.get("policy_file")
    allow_unverified = bool(params.get("allow_unverified", False))
    # `json` is accepted for schema compatibility; output is always structured.

    if not isinstance(bundle_dir, str) or not bundle_dir:
        raise ToolParamError("verify_d2 requires bundle_dir (string)")
    for name, value in (("witness_keys_dir", witness_keys_dir), ("policy_file", policy_file)):
        if value is not None and not isinstance(value, str):
            raise ToolParamError(f"verify_d2: {name} must be a string")

    bdir = Path(bundle_dir)

    # checkpoint.json
    try:
        cp_raw = (bdir / "checkpoint.json").read_text(encoding="utf-8")
    except OSError as exc:
        return _fail_result(EXIT_READ, f"checkpoint.json not readable: {exc}")
    try:
        cp = json.loads(cp_raw)
    except json.JSONDecodeError as exc:
        return _fail_result(EXIT_FORMAT, f"checkpoint.json invalid JSON: {exc}")
    if not isinstance(cp, dict):
        return _fail_result(EXIT_FORMAT, "checkpoint.json must be a JSON object")

    root_hex = cp.get("root")
    if (
        not isinstance(root_hex, str)
        or len(root_hex) != 64
        or any(c not in "0123456789abcdef" for c in root_hex)
    ):
        return _fail_result(EXIT_FORMAT, "checkpoint.json root must be 64 lowercase hex characters")
    tree_size_json = cp.get("tree_size")
    leaf_index_json = cp.get("leaf_index")
    if (
        not isinstance(tree_size_json, int)
        or isinstance(tree_size_json, bool)
        or not isinstance(leaf_index_json, int)
        or isinstance(leaf_index_json, bool)
    ):
        return _fail_result(EXIT_FORMAT, "checkpoint.json tree_size and leaf_index must be integers")

    # root.bin + checkpoint.note
    try:
        root_bin = (bdir / "root.bin").read_bytes()
    except OSError as exc:
        return _fail_result(EXIT_READ, f"root.bin not readable: {exc}")
    if len(root_bin) != 32:
        return _fail_result(EXIT_FORMAT, "root.bin must be exactly 32 bytes")
    try:
        note_text = (bdir / "checkpoint.note").read_text(encoding="utf-8")
    except OSError as exc:
        return _fail_result(EXIT_READ, f"checkpoint.note not readable: {exc}")

    try:
        note = parse_note_d2(note_text)
    except ValueError as exc:
        return _fail_result(EXIT_FORMAT, str(exc))

    if note.is_legacy:
        return _fail_result(
            EXIT_QUORUM, f"legacy origin {note.origin} is not witnessed (D2 not applicable)"
        )

    policy, trusted_keys, keys_provided = build_policy_from_sources(
        policy_file, witness_keys_dir, None
    )

    try:
        verify_root_against_json(note, root_bin, tree_size_json)
    except ValueError as exc:
        return _fail_result(EXIT_CRYPTO, str(exc))
    try:
        validate_leaf_index(leaf_index_json, tree_size_json)
    except ValueError as exc:
        return _fail_result(EXIT_FORMAT, str(exc))

    bundle_res, b_code, b_err = verify_bundle_artifacts(
        str(bdir), leaf_index_json, tree_size_json, note.root, trusted_keys
    )
    if b_err is not None:
        return _fail_result(b_code, b_err)

    lines = split_note_lines(note_text)
    sig_lines = lines[3:] if len(lines) > 3 else []
    try:
        process_signatures(note, sig_lines, policy)
    except ValueError as exc:
        msg = str(exc)
        return _fail_result(classify_error(msg), msg)

    verdict = verify_quorum(
        note, policy, note.log_signature_verified, keys_provided, allow_unverified
    )
    details = verdict.to_dict()
    details["merkle_verified"] = bundle_res.merkle_verified
    details["receipt_verified"] = bundle_res.receipt_verified
    details["tsa_status"] = bundle_res.tsa_status
    return {
        "ok": verdict.ok,
        "status": verdict.status,
        "exit_code": verdict.exit_code,
        "message": verdict.message,
        "details": details,
    }


# ---------------------------------------------------------------------------
# verify_evidence_pack tool
# ---------------------------------------------------------------------------


def _ev_fail(exit_code: int, errors: list[str]) -> dict:
    details = {
        "ok": False,
        "status": "FAIL",
        "exit_code": exit_code,
        "systemId": "",
        "systemVersion": "",
        "retentionClass": "",
        "complianceCount": 0,
        "envelopeCount": 0,
        "testReportCount": 0,
        "outOfEnvelopeCount": 0,
        "retentionSealReceiptId": "",
        "warnings": [],
        "errors": list(errors),
    }
    return {
        "ok": False,
        "status": "FAIL",
        "exit_code": exit_code,
        "message": "; ".join(errors),
        "details": details,
    }


def _ev_message(verdict: dict) -> str:
    if verdict.get("ok"):
        return (
            f"OK: evidence pack verified "
            f"({verdict.get('systemId', '')}@{verdict.get('systemVersion', '')})"
        )
    errors = [str(e) for e in (verdict.get("errors") or ["verification failed"])]
    joined = "; ".join(errors)
    if verdict.get("status") == "UNVERIFIED":
        return joined
    return f"FAIL: {joined}"


def run_verify_evidence_pack(params: dict) -> dict:
    """Verify an Auditor Evidence Pack with its Ed25519 retention seal.

    Fail-closed: without trusted keys the pack cannot be authenticated and the
    result is FAIL/UNVERIFIED with a non-zero exit code, never ok=true / 0.
    """
    pack_dir = params.get("pack_dir")
    policy_file = params.get("policy_file")
    trust_keys_dir = params.get("trust_keys_dir")
    allow_unverified = bool(params.get("allow_unverified", False))
    # `json` is accepted for schema compatibility; output is always structured.

    if not isinstance(pack_dir, str) or not pack_dir:
        raise ToolParamError("verify_evidence_pack requires pack_dir (string)")
    for name, value in (("policy_file", policy_file), ("trust_keys_dir", trust_keys_dir)):
        if value is not None and not isinstance(value, str):
            raise ToolParamError(f"verify_evidence_pack: {name} must be a string")

    pack_path = Path(pack_dir)
    if pack_path.is_dir():
        manifest_path: Path | None = None
        for name in ("manifest.json", "evidence-pack.json"):
            candidate = pack_path / name
            if candidate.is_file():
                manifest_path = candidate
                break
        if manifest_path is None:
            return _ev_fail(EXIT_READ, ["manifest.json not found in evidence pack directory"])
    elif pack_path.is_file():
        manifest_path = pack_path
    else:
        return _ev_fail(EXIT_READ, [f"evidence pack not readable: {pack_dir}"])

    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        return _ev_fail(EXIT_READ, [f"read manifest: {exc}"])

    try:
        manifest, seal, manifest_canon = parse_evidence_pack_document(raw)
    except ValueError as exc:
        return _ev_fail(EXIT_FORMAT, [str(exc)])

    # A separate retentionSeal.json in the pack directory takes priority.
    if pack_path.is_dir():
        seal_path = pack_path / "retentionSeal.json"
        if seal_path.is_file():
            try:
                file_seal_raw = seal_path.read_text(encoding="utf-8")
            except OSError as exc:
                return _ev_fail(EXIT_READ, [f"read retentionSeal.json: {exc}"])
            try:
                file_seal = json.loads(file_seal_raw)
            except json.JSONDecodeError as exc:
                return _ev_fail(EXIT_FORMAT, [f"invalid retentionSeal.json: {exc}"])
            if isinstance(file_seal, dict):
                seal = file_seal

    policy, trusted_keys, _keys_provided = build_policy_from_sources(
        policy_file, None, trust_keys_dir
    )

    verdict = verify_evidence_pack_strict(
        manifest, seal, manifest_canon, trusted_keys, allow_unverified
    )
    return {
        "ok": bool(verdict["ok"]),
        "status": verdict["status"],
        "exit_code": verdict["exit_code"],
        "message": _ev_message(verdict),
        "details": verdict,
    }


# ---------------------------------------------------------------------------
# explain_verdict tool
# ---------------------------------------------------------------------------


def explain_verdict(params: dict) -> str:
    """Translate an exit code or status into human-readable language."""
    status = params.get("status")
    exit_code = params.get("exit_code")

    if status is not None and not isinstance(status, str):
        raise ToolParamError("explain_verdict: status must be a string")
    if exit_code is not None and (not isinstance(exit_code, int) or isinstance(exit_code, bool)):
        raise ToolParamError("explain_verdict: exit_code must be an integer")
    if status is None and exit_code is None:
        raise ToolParamError("explain_verdict requires exit_code or status")

    if status:
        if status == "OK":
            return "OK: verification succeeded. The D2/C2SP checkpoint is signed and verified against trusted keys."
        if status == "UNVERIFIED":
            return (
                "UNVERIFIED: no trusted keys available, or --allow-unverified was used "
                "without full verification. Never treated as OK/0 without trusted keys."
            )
        if status == "FAIL":
            code = exit_code if exit_code is not None else "unknown"
            return f"FAIL: verification failed (exit code {code}). See error details."
        if status == "WARNING":
            return "WARNING: legacy status, replaced by UNVERIFIED in the current version."
        return f"Unknown status: {status}"

    assert isinstance(exit_code, int)
    if exit_code == EXIT_OK:
        return "OK (0): verification succeeded; the checkpoint is valid and signed."
    if exit_code == EXIT_USAGE:
        return "Usage error (2): invalid command line arguments."
    if exit_code == EXIT_READ:
        return "Read error (3): a bundle file or directory could not be read."
    if exit_code == EXIT_FORMAT:
        return (
            "Format error (4): checkpoint.note, checkpoint.json, root.bin, "
            "or non-canonical base64."
        )
    if exit_code == EXIT_CRYPTO:
        return (
            "Cryptographic/integrity error (10): invalid log signature, root mismatch, "
            "or invalid retention seal."
        )
    if exit_code == EXIT_QUORUM:
        return (
            "Insufficient quorum / missing trust keys (17): fewer than 2 verified "
            "cosignatures, same operator, fail-open with provided keys, or no trusted "
            "keys (legacy). Never OK/0 without trusted keys."
        )
    if exit_code == EXIT_POLICY:
        return (
            "Policy violation (18): LogVkey declared but log signature missing; "
            "retention seal not trusted by policy."
        )
    return f"Unknown exit code: {exit_code}"


# ---------------------------------------------------------------------------
# Tool specs (tools/list)
# ---------------------------------------------------------------------------

TOOL_SPECS = [
    {
        "name": "verify_d2",
        "description": (
            "Offline D2/C2SP verification over a checkpoint bundle "
            "(checkpoint.json, root.bin, checkpoint.note). Fail-closed: without "
            "trusted keys the result is never OK/0."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_dir": {
                    "type": "string",
                    "description": "Bundle directory containing checkpoint.json, root.bin and checkpoint.note",
                },
                "witness_keys_dir": {
                    "type": "string",
                    "description": "Directory with witness public key .hex files (optional)",
                },
                "policy_file": {
                    "type": "string",
                    "description": (
                        "Additional JSON policy file (logs, witnesses, receipt_keys); "
                        "merged with the server trusted keys (optional)"
                    ),
                },
                "allow_unverified": {
                    "type": "boolean",
                    "description": "If true and no trusted keys are available, return UNVERIFIED (exit != 0) instead of FAIL",
                    "default": False,
                },
                "json": {
                    "type": "boolean",
                    "description": "Always true: output is structured JSON",
                    "default": True,
                },
            },
            "required": ["bundle_dir"],
        },
    },
    {
        "name": "verify_evidence_pack",
        "description": (
            "Verify an Auditor Evidence Pack with its Ed25519 retention seal. "
            "Fail-closed: without trusted keys the pack cannot be authenticated."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack_dir": {
                    "type": "string",
                    "description": "Evidence pack directory (manifest.json, retentionSeal.json) or path to a manifest file",
                },
                "policy_file": {
                    "type": "string",
                    "description": "JSON policy file with receipt_keys/logs/witnesses (optional; merged with server trusted keys)",
                },
                "trust_keys_dir": {
                    "type": "string",
                    "description": "Directory with trusted .hex public keys (optional)",
                },
                "allow_unverified": {
                    "type": "boolean",
                    "description": "If true and no trusted keys are available, return UNVERIFIED (exit != 0)",
                    "default": False,
                },
                "json": {
                    "type": "boolean",
                    "description": "Always true: output is structured JSON",
                    "default": True,
                },
            },
            "required": ["pack_dir"],
        },
    },
    {
        "name": "explain_verdict",
        "description": "Translate an exit code or status into human-readable language.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "exit_code": {
                    "type": "integer",
                    "description": "Exit code (0, 2, 3, 4, 10, 17, 18); one of exit_code/status is required",
                },
                "status": {
                    "type": "string",
                    "description": "Status (OK, UNVERIFIED, FAIL); one of exit_code/status is required",
                },
            },
            "required": [],
        },
    },
]


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 over stdio
# ---------------------------------------------------------------------------


def _wrap_result(payload: dict | str) -> dict:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _wrap_error(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def dispatch_tool_call(params: dict) -> dict:
    name = params.get("name")
    args = params.get("arguments")
    if not isinstance(args, dict):
        args = {}
    if name == "verify_d2":
        return _wrap_result(run_verify_d2(args))
    if name == "verify_evidence_pack":
        return _wrap_result(run_verify_evidence_pack(args))
    if name == "explain_verdict":
        return _wrap_result(explain_verdict(args))
    raise UnknownToolError(f"unknown tool: {name}")


def _response(req_id: object, result: object = None, error: dict | None = None) -> dict:
    resp: dict = {"jsonrpc": "2.0", "id": req_id}
    if error is not None:
        resp["error"] = error
    else:
        resp["result"] = result
    return resp


def handle_request(line: str) -> str | None:
    """Handle one line-delimited JSON-RPC message.

    Returns the JSON response line, or None for notifications (no response).
    """
    try:
        req = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return json.dumps(
            _response(None, error={"code": JSONRPC_PARSE_ERROR, "message": "Parse error"})
        )

    if not isinstance(req, dict):
        return json.dumps(
            _response(None, error={"code": JSONRPC_INVALID_REQUEST, "message": "Invalid Request"})
        )

    method = req.get("method")
    has_id = "id" in req
    req_id = req.get("id")
    if req.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return json.dumps(
            _response(
                req_id if has_id else None,
                error={"code": JSONRPC_INVALID_REQUEST, "message": "Invalid Request"},
            )
        )

    # Notifications never get a response (MCP: notifications/initialized).
    if method == "initialized" or method.startswith("notifications/") or not has_id:
        return None

    params = req.get("params")
    if not isinstance(params, dict):
        params = {}

    try:
        if method == "initialize":
            result: object = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOL_SPECS}
        elif method == "tools/call":
            try:
                result = dispatch_tool_call(params)
            except UnknownToolError as exc:
                return json.dumps(
                    _response(
                        req_id,
                        error={"code": JSONRPC_METHOD_NOT_FOUND, "message": str(exc)},
                    )
                )
            except ToolParamError as exc:
                result = _wrap_error(str(exc))
            except Exception as exc:  # tool internal error -> isError content
                result = _wrap_error(f"internal tool error: {exc}")
        else:
            return json.dumps(
                _response(
                    req_id,
                    error={"code": JSONRPC_METHOD_NOT_FOUND, "message": f"Method not found: {method}"},
                )
            )
        return json.dumps(_response(req_id, result=result))
    except Exception as exc:  # pragma: no cover - defensive
        return json.dumps(
            _response(
                req_id,
                error={"code": JSONRPC_INTERNAL_ERROR, "message": f"Internal error: {exc}"},
            )
        )


def serve(stdin=None, stdout=None) -> None:
    """Line-delimited JSON-RPC 2.0 loop over stdio. Logs go to stderr only."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:  # tolerate non-UTF-8 bytes on stdin instead of crashing
        sys.stdin.reconfigure(errors="replace")  # type: ignore[union-attr]
    except Exception:
        pass
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            response = handle_request(line)
        except Exception as exc:  # pragma: no cover - handle_request guards itself
            print(f"MCP error: {exc}", file=sys.stderr)
            continue
        if response is not None:
            stdout.write(response + "\n")
            stdout.flush()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    try:
        flags = parse_server_args(argv)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if flags.help_requested:
        print(USAGE)
        return 0

    trusted_policy: Policy | None = None
    if flags.trusted_policy_path:
        try:
            trusted_policy = load_policy(flags.trusted_policy_path)
        except Exception as exc:
            print(
                f"FAIL: cannot load --trusted-policy {flags.trusted_policy_path!r}: {exc}",
                file=sys.stderr,
            )
            return EXIT_USAGE

    apply_server_config(flags.trusted_keys, trusted_policy, flags.trusted_policy_path)

    if flags.parse_only:
        print(
            f"parse-only OK: trusted_keys={len(flags.trusted_keys)}, "
            f"trusted_policy={flags.trusted_policy_path or 'none'}"
        )
        return 0

    serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
