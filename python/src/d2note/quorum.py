from __future__ import annotations

from dataclasses import asdict, dataclass

from .parser import CheckpointNote
from .policy import Policy

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_READ = 3
EXIT_FORMAT = 4
EXIT_CRYPTO = 10
EXIT_QUORUM = 17
EXIT_POLICY = 18


@dataclass
class VerdictOutput:
    ok: bool
    status: str  # "OK", "WARNING", "FAIL"
    exit_code: int
    message: str
    origin: str | None = None
    tree_size: int | None = None
    root: str | None = None
    cosignatures: int = 0
    verified: int = 0
    legacy: bool = False
    log_verified: bool = False
    merkle_verified: bool = False
    receipt_verified: bool = False
    tsa_status: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def verify_root_against_json(note: CheckpointNote, root_bin: bytes, tree_size_json: int) -> None:
    if note.root != root_bin:
        raise ValueError("checkpoint.note root differs from root.bin")
    if note.tree_size != tree_size_json:
        raise ValueError(
            f"checkpoint.note tree_size {note.tree_size} differs from checkpoint.json {tree_size_json}"
        )


def validate_leaf_index(leaf_index: int, tree_size: int) -> None:
    if leaf_index >= tree_size:
        raise ValueError(
            f"checkpoint.json leaf_index {leaf_index} must be less than tree_size {tree_size}"
        )


def verify_quorum(
    note: CheckpointNote,
    policy: Policy | None,
    log_signature_verified: bool,
    keys_provided: bool,
) -> VerdictOutput:
    cosigs = note.distinct_cosignatures()
    verified = note.verified_cosignatures()
    root_hex = note.root.hex()

    if policy is not None and policy.log_vkey_for_origin(note.origin) is not None and not log_signature_verified:
        return VerdictOutput(
            ok=False,
            status="FAIL",
            exit_code=EXIT_POLICY,
            origin=note.origin,
            tree_size=note.tree_size,
            root=root_hex,
            cosignatures=cosigs,
            verified=verified,
            log_verified=log_signature_verified,
            message="log checkpoint signature required but not verified",
        )

    if cosigs >= 2 and verified == 0 and keys_provided:
        return VerdictOutput(
            ok=False,
            status="FAIL",
            exit_code=EXIT_QUORUM,
            origin=note.origin,
            tree_size=note.tree_size,
            root=root_hex,
            cosignatures=cosigs,
            verified=verified,
            log_verified=log_signature_verified,
            message="at least 2 witness cosignatures must verify with witness-keys, verified 0 (keys provided but none verified)",
        )

    if cosigs >= 2 and verified >= 2:
        return VerdictOutput(
            ok=True,
            status="OK",
            exit_code=EXIT_OK,
            origin=note.origin,
            tree_size=note.tree_size,
            root=root_hex,
            cosignatures=cosigs,
            verified=verified,
            log_verified=log_signature_verified,
            message=f"OK: checkpoint.note binds tree_size {note.tree_size} and root {root_hex} ({verified} cosignatures verified offline)",
        )

    if cosigs >= 2 and verified == 0:
        return VerdictOutput(
            ok=True,
            status="WARNING",
            exit_code=EXIT_OK,
            origin=note.origin,
            tree_size=note.tree_size,
            root=root_hex,
            cosignatures=cosigs,
            verified=verified,
            log_verified=log_signature_verified,
            message=f"WARNING: witness-keys absent: {cosigs} cosignatures present, none verified",
        )

    if cosigs >= 2 and 1 <= verified < 2:
        return VerdictOutput(
            ok=False,
            status="FAIL",
            exit_code=EXIT_QUORUM,
            origin=note.origin,
            tree_size=note.tree_size,
            root=root_hex,
            cosignatures=cosigs,
            verified=verified,
            log_verified=log_signature_verified,
            message=f"at least 2 witness cosignatures must verify with witness-keys, verified {verified}",
        )

    return VerdictOutput(
        ok=False,
        status="FAIL",
        exit_code=EXIT_QUORUM,
        origin=note.origin,
        tree_size=note.tree_size,
        root=root_hex,
        cosignatures=cosigs,
        verified=verified,
        log_verified=log_signature_verified,
        message=f"checkpoint.note needs at least 2 witness cosignatures, found {cosigs}",
    )


def classify_error(msg: str) -> int:
    if "log checkpoint signature required" in msg or "log signature required but no log key" in msg:
        return EXIT_POLICY
    if "log signature invalid" in msg or "key_id mismatch" in msg or "root differs" in msg:
        return EXIT_CRYPTO
    if "at least 2 witness cosignatures" in msg or "needs at least 2 witness cosignatures" in msg:
        return EXIT_QUORUM
    if any(
        k in msg
        for k in (
            "invalid D2 signature line",
            "blank line",
            "not base64",
            "does not match origin",
            "requires a blank line",
            "truncated",
        )
    ):
        return EXIT_FORMAT
    return EXIT_QUORUM
