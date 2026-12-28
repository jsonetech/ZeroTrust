from __future__ import annotations

import json
from pathlib import Path

import pytest

from d2note import (
    EXIT_QUORUM,
    classify_error,
    decode_witness_public_key,
    derive_key_id,
    parse_note_d2,
    parse_policy_dict,
    process_signatures,
    split_note_lines,
    verify_quorum,
)

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "testdata" / "vectors" / "manifest.json"
MANIFEST = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def test_key_id_and_c2sp_base64_s1() -> None:
    ml_pub = decode_witness_public_key(MANIFEST["keys"]["witness_ml_pub_hex"])
    assert len(ml_pub) == 1312
    assert derive_key_id("w-mldsa", 0x06, ml_pub).hex() == MANIFEST["keys"]["witness_ml_key_id_hex"]

    ed2_hex = decode_witness_public_key(MANIFEST["keys"]["witness_ed2_pub_hex"])
    ed2_b64 = decode_witness_public_key(MANIFEST["keys"]["witness_ed2_pub_b64"])
    assert ed2_b64 == ed2_hex


@pytest.mark.parametrize("tc", MANIFEST["cases"], ids=lambda c: c["id"])
def test_shared_vector(tc: dict) -> None:
    policy = parse_policy_dict(tc["policy"]) if tc.get("policy") else None
    try:
        note = parse_note_d2(tc["note_text"])
        if note.is_legacy:
            assert tc.get("expect_legacy") is True
            assert tc["expect_ok"] is False
            assert EXIT_QUORUM == tc["expect_exit"]
            return
        lines = split_note_lines(tc["note_text"])
        sig_lines = lines[3:] if len(lines) > 3 else []
        process_signatures(note, sig_lines, policy)
        verdict = verify_quorum(note, policy, note.log_signature_verified, tc["keys_provided"], allow_unverified=tc.get("allow_unverified", False))
        assert verdict.ok == tc["expect_ok"]
        assert verdict.status == tc["expect_status"]
        assert verdict.exit_code == tc["expect_exit"]
    except ValueError as exc:
        assert tc["expect_ok"] is False
        assert tc["expect_status"] == "FAIL"
        assert classify_error(str(exc)) == tc["expect_exit"]
