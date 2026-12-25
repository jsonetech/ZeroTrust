from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .crypto import decode_hex, decode_public_key_32, decode_witness_public_key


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


def parse_policy_dict(data: dict[str, Any]) -> Policy:
    policy = Policy()
    for lg in data.get("logs") or []:
        pk = decode_public_key_32(lg["public_key"])
        key_id = decode_hex(lg["key_id"])
        if len(key_id) != 4:
            raise ValueError(f"log key_id for {lg['origin']} must be 4 hex bytes")
        policy.log_vkeys.append(LogVkey(origin=lg["origin"], key_id=key_id, public_key=pk))
    for w in data.get("witnesses") or []:
        pk = decode_witness_public_key(w["vkey"])
        policy.witnesses.append(WitnessPolicy(name=w["name"], operator=w["operator"], public_key=pk))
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
