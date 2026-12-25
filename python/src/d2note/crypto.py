from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_44

EM_DASH = "\u2014"
ED25519_PUBKEY_SIZE = 32
ED25519_SIG_SIZE = 64
ED25519_COSIG_PAYLOAD_SIZE = 4 + 8 + ED25519_SIG_SIZE  # 76
LOG_SIG_PAYLOAD_SIZE = 68
MLDSA44_PUBKEY_SIZE = 1312
MLDSA44_SIG_SIZE = 2420
MLDSA44_PAYLOAD_SIZE = 4 + 8 + MLDSA44_SIG_SIZE  # 2432
COSIGNATURE_DOMAIN = "cosignature/v1"

PAYLOAD_TYPE_LOG = 0x01
PAYLOAD_TYPE_ED25519 = 0x04
PAYLOAD_TYPE_MLDSA44 = 0x06

_B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")


def derive_key_id(name: str, typ: int, public_key: bytes) -> bytes:
    """key_id = SHA-256(name || 0x0A || type || public_key)[0:4]."""
    h = hashlib.sha256()
    h.update(name.encode("utf-8"))
    h.update(b"\x0a")
    h.update(bytes([typ & 0xFF]))
    h.update(public_key)
    return h.digest()[:4]


def key_id_equal(got: bytes, expected: bytes) -> bool:
    return len(got) == 4 and len(expected) == 4 and hmac.compare_digest(got, expected)


def is_zero_key(pub: bytes) -> bool:
    return all(b == 0 for b in pub)


def build_cosignature_message(timestamp: int, canonical_text: bytes) -> bytes:
    return f"{COSIGNATURE_DOMAIN}\ntime {timestamp}\n".encode("utf-8") + canonical_text


def decode_base64_strict(b64: str) -> bytes:
    if not b64 or any(c.isspace() for c in b64):
        raise ValueError("invalid base64: empty or contains whitespace")
    if len(b64) % 4 != 0 or not _B64_RE.match(b64):
        raise ValueError("invalid base64: bad characters or padding")
    try:
        raw = base64.b64decode(b64.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64: {exc}") from exc
    if base64.b64encode(raw).decode("ascii") != b64:
        raise ValueError("invalid base64: non-canonical padding")
    return raw


def decode_hex(hex_str: str) -> bytes:
    if len(hex_str) % 2 != 0 or not _HEX_RE.match(hex_str):
        raise ValueError("invalid hex string")
    return bytes.fromhex(hex_str)


def decode_public_key_32(val: str) -> bytes:
    try:
        b = decode_hex(val)
        if len(b) == ED25519_PUBKEY_SIZE:
            return b
    except ValueError:
        pass
    try:
        b = decode_base64_strict(val)
        if len(b) == ED25519_PUBKEY_SIZE:
            return b
    except ValueError:
        pass
    raise ValueError("public key must be 32 bytes in hex or base64 C2SP")


def decode_witness_public_key(val: str) -> bytes:
    try:
        b = decode_hex(val)
        if len(b) in (ED25519_PUBKEY_SIZE, MLDSA44_PUBKEY_SIZE):
            return b
    except ValueError:
        pass
    try:
        b = decode_base64_strict(val)
        if len(b) in (ED25519_PUBKEY_SIZE, MLDSA44_PUBKEY_SIZE):
            return b
    except ValueError:
        pass
    raise ValueError(
        "witness public key must be Ed25519 (32 bytes) or ML-DSA-44 (1312 bytes) in hex or base64"
    )


def classify_payload(payload: bytes) -> int:
    length = len(payload)
    if length == LOG_SIG_PAYLOAD_SIZE:
        return PAYLOAD_TYPE_LOG
    if length == ED25519_COSIG_PAYLOAD_SIZE:
        return PAYLOAD_TYPE_ED25519
    if length == MLDSA44_PAYLOAD_SIZE:
        return PAYLOAD_TYPE_MLDSA44
    raise ValueError(f"payload length not supported: {length}")


def validate_witness_id(wid: str) -> None:
    if not wid:
        raise ValueError("witness_id empty")
    if any(c in (" ", "\t", "\r", "\n") for c in wid):
        raise ValueError("witness_id contains whitespace")


def verify_ed25519(witness_id: str, signature: bytes, message: bytes, public_key: bytes) -> bool:
    if len(public_key) != ED25519_PUBKEY_SIZE:
        raise ValueError(f"key for {witness_id} is not 32 bytes")
    if len(signature) != ED25519_SIG_SIZE:
        return False
    try:
        pk = Ed25519PublicKey.from_public_bytes(public_key)
        pk.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_mldsa44(witness_id: str, signature: bytes, message: bytes, public_key: bytes) -> bool:
    if len(signature) != MLDSA44_SIG_SIZE:
        raise ValueError(f"ML-DSA-44 signature for {witness_id} is not {MLDSA44_SIG_SIZE} bytes")
    if len(public_key) != MLDSA44_PUBKEY_SIZE:
        return False
    try:
        return bool(ML_DSA_44.verify(public_key, message, signature))
    except Exception:
        return False
