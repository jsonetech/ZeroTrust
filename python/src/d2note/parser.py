from __future__ import annotations

from dataclasses import dataclass, field

from .crypto import (
    EM_DASH,
    MLDSA44_SIG_SIZE,
    PAYLOAD_TYPE_ED25519,
    PAYLOAD_TYPE_LOG,
    PAYLOAD_TYPE_MLDSA44,
    build_cosignature_message,
    classify_payload,
    decode_base64_strict,
    derive_key_id,
    key_id_equal,
    validate_witness_id,
    verify_ed25519,
    verify_mldsa44,
)
from .policy import Policy


@dataclass
class LogSignature:
    witness_id: str
    key_id: bytes
    signature: bytes


@dataclass
class Cosignature:
    witness_id: str
    type: int
    signature: bytes
    payload: bytes
    key_id: bytes | None = None
    timestamp: bytes | None = None
    verified: bool = False


@dataclass
class CheckpointNote:
    origin: str = ""
    tree_size: int = 0
    root: bytes = b""
    canonical_text: bytes = b""
    log_signature: LogSignature | None = None
    log_signature_verified: bool = False
    cosignatures: list[Cosignature] = field(default_factory=list)
    is_legacy: bool = False
    operators_distinct_count: int = 0
    verified_operators_count: int = 0

    def distinct_cosignatures(self) -> int:
        if self.operators_distinct_count > 0 or not self.cosignatures:
            return self.operators_distinct_count
        return len(
            {
                c.witness_id
                for c in self.cosignatures
                if c.type in (PAYLOAD_TYPE_ED25519, PAYLOAD_TYPE_MLDSA44)
            }
        )

    def verified_cosignatures(self) -> int:
        return self.verified_operators_count


def normalize_line_endings(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def split_note_lines(text: str) -> list[str]:
    normalized = normalize_line_endings(text)
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def parse_note_d2(text: str) -> CheckpointNote:
    lines = split_note_lines(text)
    if len(lines) < 3:
        raise ValueError("checkpoint.note is truncated")

    origin, tree_size_str, root_b64 = lines[0], lines[1], lines[2]
    note = CheckpointNote()

    if origin.startswith("nexus-zt.tlog/v1/"):
        note.is_legacy = True
        note.origin = origin
        return note
    note.origin = origin

    if not tree_size_str:
        raise ValueError("checkpoint.note tree_size is empty")
    if not tree_size_str.isascii() or not tree_size_str.isdigit():
        raise ValueError("checkpoint.note tree_size is not a decimal u64")
    if len(tree_size_str) > 1 and tree_size_str.startswith("0"):
        raise ValueError("checkpoint.note tree_size has leading zeros")
    tree_size = int(tree_size_str)
    if tree_size > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("checkpoint.note tree_size overflows u64")
    note.tree_size = tree_size

    try:
        root_bytes = decode_base64_strict(root_b64)
    except ValueError as exc:
        raise ValueError(f"checkpoint.note root_b64 is not valid base64: {exc}") from exc
    if len(root_bytes) != 32:
        raise ValueError("checkpoint.note root_b64 does not decode to 32 bytes")
    note.root = root_bytes
    note.canonical_text = f"{origin}\n{tree_size_str}\n{root_b64}\n".encode("utf-8")
    return note


def process_signatures(note: CheckpointNote, sig_lines: list[str], policy: Policy | None) -> None:
    if not sig_lines:
        return

    if sig_lines[0].strip() != "":
        raise ValueError("checkpoint.note requires a blank line before the signature lines")

    seen_witnesses: set[str] = set()
    seen_operators: set[str] = set()
    verified_operators: set[str] = set()
    seen_log_sig = False

    for line in sig_lines[1:]:
        if line == "":
            raise ValueError("blank line inside signature section")
        if not line.startswith(f"{EM_DASH} "):
            raise ValueError(f"invalid D2 signature line '{line}'")

        rest = line[2:]
        idx = rest.find(" ")
        if idx < 0:
            raise ValueError(f"invalid D2 signature line '{line}'")
        wid, b64 = rest[:idx], rest[idx + 1 :]

        try:
            validate_witness_id(wid)
        except ValueError as exc:
            raise ValueError(f"invalid D2 signature line '{line}'") from exc

        try:
            payload = decode_base64_strict(b64)
        except ValueError as exc:
            raise ValueError(f"signature payload of {wid} is not base64: {exc}") from exc

        try:
            typ = classify_payload(payload)
        except ValueError as exc:
            raise ValueError(f"invalid D2 signature line '{line}'") from exc

        if typ == PAYLOAD_TYPE_LOG:
            if wid != note.origin:
                raise ValueError("log signature witness_id does not match origin")
            if seen_log_sig:
                continue
            seen_log_sig = True

            key_id = payload[0:4]
            sig = payload[4:68]
            if policy is not None:
                log_vkey = policy.log_vkey_for_origin(note.origin)
                if log_vkey is None:
                    raise ValueError(
                        f"log signature required but no log key declared in policy for origin {note.origin}"
                    )
                expected_key_id = derive_key_id(wid, PAYLOAD_TYPE_LOG, log_vkey.public_key)
                if not key_id_equal(key_id, expected_key_id):
                    raise ValueError(f"log signature key_id mismatch for origin {note.origin}")
                if not verify_ed25519(wid, sig, note.canonical_text, log_vkey.public_key):
                    raise ValueError(f"log signature invalid for origin {note.origin}")
                note.log_signature_verified = True

            note.log_signature = LogSignature(witness_id=wid, key_id=key_id, signature=sig)

        elif typ == PAYLOAD_TYPE_ED25519:
            if wid in seen_witnesses:
                continue
            seen_witnesses.add(wid)

            op = (policy.operator_for_witness(wid) if policy is not None else "") or wid
            seen_operators.add(op)

            key_id = payload[0:4]
            ts_bytes = payload[4:12]
            ts = int.from_bytes(ts_bytes, "big")
            sig = payload[12:76]
            msg = build_cosignature_message(ts, note.canonical_text)

            verified = False
            pub_key = policy.witness_public_key(wid) if policy is not None else None
            if pub_key is not None:
                expected_key_id = derive_key_id(wid, PAYLOAD_TYPE_ED25519, pub_key)
                if not key_id_equal(key_id, expected_key_id):
                    raise ValueError(f"cosignature key_id mismatch for {wid}")
                verified = verify_ed25519(wid, sig, msg, pub_key)
            if verified:
                verified_operators.add(op)

            note.cosignatures.append(
                Cosignature(
                    witness_id=wid,
                    type=PAYLOAD_TYPE_ED25519,
                    key_id=key_id,
                    timestamp=ts_bytes,
                    signature=sig,
                    payload=payload,
                    verified=verified,
                )
            )

        elif typ == PAYLOAD_TYPE_MLDSA44:
            if wid in seen_witnesses:
                continue
            seen_witnesses.add(wid)

            op = (policy.operator_for_witness(wid) if policy is not None else "") or wid
            seen_operators.add(op)

            key_id = payload[0:4]
            ts_bytes = payload[4:12]
            ts = int.from_bytes(ts_bytes, "big")
            sig = payload[12 : 12 + MLDSA44_SIG_SIZE]
            msg = build_cosignature_message(ts, note.canonical_text)

            verified = False
            pub_key = policy.witness_public_key(wid) if policy is not None else None
            if pub_key is not None:
                expected_key_id = derive_key_id(wid, PAYLOAD_TYPE_MLDSA44, pub_key)
                if not key_id_equal(key_id, expected_key_id):
                    raise ValueError(f"cosignature key_id mismatch for {wid}")
                verified = verify_mldsa44(wid, sig, msg, pub_key)
            if verified:
                verified_operators.add(op)

            note.cosignatures.append(
                Cosignature(
                    witness_id=wid,
                    type=PAYLOAD_TYPE_MLDSA44,
                    key_id=key_id,
                    timestamp=ts_bytes,
                    signature=sig,
                    payload=payload,
                    verified=verified,
                )
            )

    note.operators_distinct_count = len(seen_operators)
    note.verified_operators_count = len(verified_operators)
