from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

from .bundle import BundleVerification, verify_bundle_artifacts
from .parser import parse_note_d2, process_signatures, split_note_lines
from .policy import Policy, load_policy, merge_witness_keys, read_witness_keys_dir
from .quorum import (
    EXIT_CRYPTO,
    EXIT_FORMAT,
    EXIT_QUORUM,
    EXIT_READ,
    EXIT_USAGE,
    VerdictOutput,
    classify_error,
    validate_leaf_index,
    verify_quorum,
    verify_root_against_json,
)


@dataclass
class CliOptions:
    bundle_dir: str | None = None
    note_file: str | None = None
    witness_keys_dir: str | None = None
    policy_file: str | None = None
    json_output: bool = False
    allow_unverified: bool = False


def parse_args(args: list[str]) -> CliOptions:
    if not args:
        raise ValueError(
            "usage: verify-d2 <bundle-dir> [witness-keys-dir] [--policy <file>] [--allow-unverified] [--json] | "
            "verify-d2 --note <file> [--witness-keys <dir>] [--policy <file>] [--allow-unverified] [--json]"
        )
    opts = CliOptions()
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "verify":
            i += 1
            continue
        if arg == "--policy":
            if i + 1 >= len(args):
                raise ValueError("--policy requires a file path")
            i += 1
            opts.policy_file = args[i]
        elif arg == "--note":
            if i + 1 >= len(args):
                raise ValueError("--note requires a file path")
            i += 1
            opts.note_file = args[i]
        elif arg == "--witness-keys":
            if i + 1 >= len(args):
                raise ValueError("--witness-keys requires a directory path")
            i += 1
            opts.witness_keys_dir = args[i]
        elif arg == "--allow-unverified":
            opts.allow_unverified = True
        elif arg == "--json":
            opts.json_output = True
        elif arg.startswith("-"):
            raise ValueError(f"unknown flag: {arg}")
        elif opts.bundle_dir is None and opts.note_file is None:
            opts.bundle_dir = arg
        elif opts.witness_keys_dir is None:
            opts.witness_keys_dir = arg
        else:
            raise ValueError(f"unexpected positional argument: {arg}")
        i += 1

    if opts.bundle_dir is None and opts.note_file is None:
        raise ValueError("must specify <bundle-dir> or --note <file>")
    return opts


def run(opts: CliOptions) -> VerdictOutput:
    policy: Policy | None = None
    if opts.policy_file:
        try:
            policy = load_policy(opts.policy_file)
        except OSError as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_READ, message=f"policy not readable: {exc}")
        except Exception as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_FORMAT, message=f"policy invalid: {exc}")

    root_bin: bytes | None = None
    tree_size_json: int | None = None
    leaf_index_json: int | None = None
    note_text: str

    if opts.bundle_dir:
        bdir = Path(opts.bundle_dir)
        try:
            cp = json.loads((bdir / "checkpoint.json").read_text(encoding="utf-8"))
        except OSError as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_READ, message=str(exc))
        except Exception as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_FORMAT, message=str(exc))

        root_hex = cp.get("root")
        if (
            not isinstance(root_hex, str)
            or len(root_hex) != 64
            or any(c not in "0123456789abcdef" for c in root_hex)
        ):
            return VerdictOutput(
                ok=False,
                status="FAIL",
                exit_code=EXIT_FORMAT,
                message="checkpoint.json root must be 64 lowercase hex characters",
            )
        tree_size_json = cp.get("tree_size")
        leaf_index_json = cp.get("leaf_index")
        if not isinstance(tree_size_json, int) or not isinstance(leaf_index_json, int):
            return VerdictOutput(
                ok=False,
                status="FAIL",
                exit_code=EXIT_FORMAT,
                message="checkpoint.json tree_size and leaf_index must be integers",
            )

        try:
            root_bin = (bdir / "root.bin").read_bytes()
        except OSError as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_READ, message=f"root.bin not readable: {exc}")
        if len(root_bin) != 32:
            return VerdictOutput(
                ok=False, status="FAIL", exit_code=EXIT_FORMAT, message="root.bin must be exactly 32 bytes"
            )

        note_path = Path(opts.note_file) if opts.note_file else bdir / "checkpoint.note"
        try:
            note_text = note_path.read_text(encoding="utf-8")
        except OSError as exc:
            return VerdictOutput(
                ok=False, status="FAIL", exit_code=EXIT_READ, message=f"checkpoint.note not readable: {exc}"
            )
    else:
        try:
            note_text = Path(opts.note_file or "").read_text(encoding="utf-8")
        except OSError as exc:
            return VerdictOutput(
                ok=False, status="FAIL", exit_code=EXIT_READ, message=f"checkpoint.note not readable: {exc}"
            )

    try:
        note = parse_note_d2(note_text)
    except ValueError as exc:
        return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_FORMAT, message=str(exc))

    if note.is_legacy:
        return VerdictOutput(
            ok=False,
            status="FAIL",
            exit_code=EXIT_QUORUM,
            origin=note.origin,
            legacy=True,
            message=f"legacy origin {note.origin} is not witnessed (D2 not applicable)",
        )

    bundle_res = BundleVerification()
    if root_bin is not None and tree_size_json is not None and leaf_index_json is not None:
        try:
            verify_root_against_json(note, root_bin, tree_size_json)
        except ValueError as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_CRYPTO, message=str(exc))
        try:
            validate_leaf_index(leaf_index_json, tree_size_json)
        except ValueError as exc:
            return VerdictOutput(ok=False, status="FAIL", exit_code=EXIT_FORMAT, message=str(exc))
        bundle_res, b_code, b_err = verify_bundle_artifacts(
            opts.bundle_dir or "", leaf_index_json, tree_size_json, note.root, policy.trusted_receipt_keys() if policy else []
        )
        if b_err is not None:
            return VerdictOutput(ok=False, status="FAIL", exit_code=b_code, message=b_err)

    keys_provided = False
    if opts.witness_keys_dir:
        try:
            keys = read_witness_keys_dir(opts.witness_keys_dir)
            policy = merge_witness_keys(policy, keys)
            keys_provided = True
        except OSError as exc:
            return VerdictOutput(
                ok=False, status="FAIL", exit_code=EXIT_READ, message=f"witness-keys/ not readable: {exc}"
            )
    if policy is not None:
        keys_provided = True

    lines = split_note_lines(note_text)
    sig_lines = lines[3:] if len(lines) > 3 else []
    try:
        process_signatures(note, sig_lines, policy)
    except ValueError as exc:
        msg = str(exc)
        return VerdictOutput(ok=False, status="FAIL", exit_code=classify_error(msg), message=msg)

    verdict = verify_quorum(note, policy, note.log_signature_verified, keys_provided, opts.allow_unverified)
    verdict.merkle_verified = bundle_res.merkle_verified
    verdict.receipt_verified = bundle_res.receipt_verified
    verdict.tsa_status = bundle_res.tsa_status
    return verdict


def main() -> None:
    try:
        opts = parse_args(sys.argv[1:])
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        sys.exit(EXIT_USAGE)

    out = run(opts)
    if opts.json_output:
        print(json.dumps(out.to_dict(), indent=2))
    elif out.ok:
        print(out.message)
    else:
        print(f"FAIL: {out.message}", file=sys.stderr)
    sys.exit(out.exit_code)


if __name__ == "__main__":
    main()
