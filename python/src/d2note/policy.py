from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import (
    ED25519_PUBKEY_SIZE,
    PAYLOAD_TYPE_LOG,
    decode_hex,
    decode_public_key_32,
    decode_witness_public_key,
    derive_key_id,
    is_zero_key,
    key_id_equal,
)


@dataclass
class LogVkey:
    origin: str
    key_id: bytes
    public_key: bytes


@dataclass
class WitnessPolicy:
    name: str
    operator: str
    public_key: bytes


@dataclass
class Policy:
    log_vkeys: list[LogVkey] = field(default_factory=list)
    witnesses: list[WitnessPolicy] = field(default_factory=list)
    receipt_keys: list[bytes] = field(default_factory=list)

    def log_vkey_for_origin(self, origin: str) -> LogVkey | None:
        for lg in self.log_vkeys:
            if lg.origin == origin:
                return lg
        return None

    def operator_for_witness(self, wid: str) -> str:
        for w in self.witnesses:
            if w.name == wid:
                return w.operator
        return ""

    def witness_public_key(self, wid: str) -> bytes | None:
        for w in self.witnesses:
            if w.name == wid:
                return w.public_key
        return None

    def trusted_receipt_keys(self) -> list[bytes]:
        """Ed25519 trust anchors for receipts and evidence-pack seals.

        Includes explicit receipt_keys plus log-vkey and witness public keys
        (32-byte Ed25519 only), deduplicated. Mirrors Go Policy.TrustedReceiptKeys.
        """
        out: list[bytes] = []
        seen: set[str] = set()

        def add(pk: bytes) -> None:
            if len(pk) != ED25519_PUBKEY_SIZE or is_zero_key(pk):
                return
            hex_key = pk.hex()
            if hex_key in seen:
                return
            seen.add(hex_key)
            out.append(pk)

        for k in self.receipt_keys:
            add(k)
        for lg in self.log_vkeys:
            add(lg.public_key)
        for w in self.witnesses:
            add(w.public_key)
        return out


def parse_policy_dict(data: dict[str, Any]) -> Policy:
    policy = Policy()
    seen_logs: set[str] = set()
    for lg in data.get("logs") or []:
        origin = lg["origin"]
        if not origin:
            raise ValueError("log origin must not be empty")
        if origin in seen_logs:
            raise ValueError(f"duplicate log origin: {origin}")
        seen_logs.add(origin)
        pk = decode_public_key_32(lg["public_key"])
        if is_zero_key(pk):
            raise ValueError(f"log public_key for {origin} must not be all zeros")
        key_id = decode_hex(lg["key_id"])
        if len(key_id) != 4:
            raise ValueError(f"log key_id for {origin} must be 4 hex bytes")
        if not key_id_equal(key_id, derive_key_id(origin, PAYLOAD_TYPE_LOG, pk)):
            raise ValueError(f"log key_id for {origin} does not match public_key")
        policy.log_vkeys.append(LogVkey(origin=origin, key_id=key_id, public_key=pk))
    seen_names: set[str] = set()
    seen_keys: set[bytes] = set()
    for w in data.get("witnesses") or []:
        name = w["name"]
        if not name:
            raise ValueError("witness name must not be empty")
        if name in seen_names:
            raise ValueError(f"duplicate witness name: {name}")
        seen_names.add(name)
        pk = decode_witness_public_key(w["vkey"])
        if is_zero_key(pk):
            raise ValueError(f"witness vkey for {name} must not be all zeros")
        if pk in seen_keys:
            raise ValueError(f"duplicate witness public key for {name}")
        seen_keys.add(pk)
        policy.witnesses.append(WitnessPolicy(name=name, operator=w["operator"], public_key=pk))
    for raw in data.get("receipt_keys") or []:
        pk = decode_public_key_32(raw)
        if is_zero_key(pk):
            raise ValueError(f"invalid receipt_keys entry: zero key")
        policy.receipt_keys.append(pk)
    return policy


def load_policy(path: str | Path) -> Policy:
    raw = Path(path).read_text(encoding="utf-8")
    return parse_policy_dict(json.loads(raw))


def read_witness_keys_dir(directory: str | Path) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    for entry in Path(directory).iterdir():
        if not entry.is_file() or not entry.name.endswith(".hex"):
            continue
        wid = entry.name[:-4]
        try:
            content = (
                entry.read_text(encoding="utf-8")
                .replace("\r\n", "")
                .replace("\r", "")
                .replace("\n", "")
                .strip()
            )
            keys[wid] = decode_witness_public_key(content)
        except Exception:
            continue
    return keys


def merge_witness_keys(policy: Policy | None, keys: dict[str, bytes]) -> Policy | None:
    if not keys:
        return policy
    merged = Policy(
        log_vkeys=list(policy.log_vkeys) if policy else [],
        witnesses=list(policy.witnesses) if policy else [],
    )
    existing = {w.name for w in merged.witnesses}
    for wid, pk in keys.items():
        if wid in existing:
            continue
        merged.witnesses.append(WitnessPolicy(name=wid, operator=wid, public_key=pk))
    return merged
