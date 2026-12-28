from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from .crypto import is_zero_key, verify_ed25519
from .tsa import verify_bundle_tsa_tokens

RECEIPT_V12_DOMAIN = b"nexus-acp/receipt/v1.2\x00"
_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+$")


@dataclass
class BundleVerification:
    merkle_verified: bool = False
    receipt_verified: bool = False
    tsa_status: str = ""


def merkle_leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def merkle_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion_rfc9162(
    leaf: bytes,
    leaf_index: int,
    tree_size: int,
    proof: list[bytes],
    expected_root: bytes,
) -> bool:
    if tree_size == 0 or leaf_index < 0 or leaf_index >= tree_size or len(expected_root) != 32:
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = merkle_leaf_hash(leaf)
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = merkle_node_hash(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = merkle_node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def parse_inclusion_proof(raw: str) -> list[bytes]:
    proof: list[bytes] = []
    for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        trimmed = line.strip()
        if not trimmed:
            continue
        if len(trimmed) != 64 or not _LOWER_HEX_RE.match(trimmed):
            raise ValueError("inclusion-proof.txt contains non-64-char lowercase hex sibling")
        proof.append(bytes.fromhex(trimmed))
    return proof


def rebuild_signed_receipt_leaf(env: dict[str, str], receipt_canonical: bytes) -> bytes:
    prefix = (
        f'{{"alg":"{env["alg"]}","kid":"{env["kid"]}",'
        f'"payloadSha256":"{env["payloadSha256"]}","publicKeyHex":"{env["publicKeyHex"]}","receipt":'
    ).encode("utf-8")
    suffix = f',"signatureHex":"{env["signatureHex"]}"}}'.encode("utf-8")
    return prefix + receipt_canonical + suffix


def verify_receipt_envelope(
    env_raw: str, receipt_canonical: bytes, trusted_keys: list[bytes]
) -> dict[str, str]:
    try:
        env = json.loads(env_raw)
    except Exception as exc:
        raise ValueError(f"receipt.envelope.json invalid JSON: {exc}") from exc
    if not isinstance(env, dict):
        raise ValueError("receipt.envelope.json invalid JSON: expected object")
    alg = env.get("alg")
    kid = env.get("kid")
    payload_sha256 = env.get("payloadSha256")
    pub_hex = env.get("publicKeyHex")
    sig_hex = env.get("signatureHex")
    if alg != "Ed25519":
        raise ValueError(f"receipt.envelope.json alg must be Ed25519, got {alg!r}")
    if not isinstance(kid, str) or len(kid) != 16 or not _LOWER_HEX_RE.match(kid):
        raise ValueError("receipt.envelope.json kid must be 16 lowercase hex characters")
    if not isinstance(payload_sha256, str) or len(payload_sha256) != 64 or not _LOWER_HEX_RE.match(payload_sha256):
        raise ValueError("receipt.envelope.json payloadSha256 must be 64 lowercase hex characters")
    if not isinstance(pub_hex, str) or len(pub_hex) != 64 or not _LOWER_HEX_RE.match(pub_hex):
        raise ValueError("receipt.envelope.json publicKeyHex must be 64 lowercase hex characters")
    if not isinstance(sig_hex, str) or len(sig_hex) != 128 or not _LOWER_HEX_RE.match(sig_hex):
        raise ValueError("receipt.envelope.json signatureHex must be 128 lowercase hex characters")

    actual_hash = hashlib.sha256(receipt_canonical).hexdigest()
    if actual_hash != payload_sha256:
        raise ValueError(
            f"receipt.canonical.json hash {actual_hash} differs from envelope payloadSha256 {payload_sha256}"
        )
    pub_key = bytes.fromhex(pub_hex)
    if len(pub_key) != 32 or is_zero_key(pub_key):
        raise ValueError("receipt.envelope.json publicKeyHex is invalid or all-zero")
    if not trusted_keys:
        raise ValueError(
            "receipt.envelope.json publicKeyHex cannot be verified: no trust keys provided (--policy receipt_keys/logs or --witness-keys)"
        )
    if not any(pk == pub_key for pk in trusted_keys):
        raise ValueError("receipt.envelope.json publicKeyHex is not trusted by policy or witness-keys")
    expected_kid = hashlib.sha256(pub_key).hexdigest()[:16]
    if expected_kid != kid:
        raise ValueError(f"receipt.envelope.json kid {kid} differs from SHA-256(publicKey)[:8] {expected_kid}")
    sig = bytes.fromhex(sig_hex)
    if not verify_ed25519(f"receipt:{kid}", sig, RECEIPT_V12_DOMAIN + receipt_canonical, pub_key):
        raise ValueError("receipt Ed25519 signature invalid")
    return env


def verify_bundle_artifacts(
    bundle_dir: str,
    leaf_index: int,
    tree_size: int,
    root: bytes,
    trusted_keys: list[bytes] | None = None,
) -> tuple[BundleVerification, int, str | None]:
    res = BundleVerification(tsa_status="absent")
    bdir = Path(bundle_dir)
    env_path = bdir / "receipt.envelope.json"
    rec_path = bdir / "receipt.canonical.json"
    leaf_path = bdir / "receipt.leaf.canonical.json"
    proof_path = bdir / "inclusion-proof.txt"

    has_env = env_path.is_file()
    has_rec = rec_path.is_file()
    has_leaf = leaf_path.is_file()
    has_proof = proof_path.is_file()

    rebuilt_leaf: bytes | None = None
    if has_env or has_rec:
        if not (has_env and has_rec):
            return res, 4, "bundle must contain both receipt.envelope.json and receipt.canonical.json"
        try:
            env = verify_receipt_envelope(env_path.read_text(encoding="utf-8"), rec_path.read_bytes(), trusted_keys or [])
            rebuilt_leaf = rebuild_signed_receipt_leaf(env, rec_path.read_bytes())
            res.receipt_verified = True
        except ValueError as exc:
            msg = str(exc)
            code = 4 if ("invalid JSON" in msg or "must be " in msg) else 10
            if "not trusted" in msg or "no trust keys provided" in msg:
                code = 18
            return res, code, msg

    if has_leaf or has_proof:
        if not has_proof:
            return res, 4, "bundle has receipt.leaf.canonical.json without inclusion-proof.txt"
        if has_leaf:
            leaf_bytes = leaf_path.read_bytes()
            if rebuilt_leaf is not None and rebuilt_leaf != leaf_bytes:
                return res, 10, "rebuilt canonical receipt leaf differs from receipt.leaf.canonical.json"
        elif rebuilt_leaf is not None:
            leaf_bytes = rebuilt_leaf
        else:
            return res, 4, "bundle has inclusion-proof.txt without receipt.leaf.canonical.json or receipt envelope"
        try:
            proof = parse_inclusion_proof(proof_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            return res, 4, str(exc)
        if not verify_inclusion_rfc9162(leaf_bytes, leaf_index, tree_size, proof, root):
            return res, 10, "Merkle inclusion proof verification failed"
        res.merkle_verified = True

    tsa_status, tsa_code, tsa_err = verify_bundle_tsa_tokens(bundle_dir, root)
    if tsa_err is not None:
        return res, tsa_code, tsa_err
    res.tsa_status = tsa_status

    return res, 0, None
