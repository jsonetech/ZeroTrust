#!/usr/bin/env python3
"""Cross-client end-to-end verifier for RFC 9162 Merkle proofs, Ed25519 receipts, and TSA status."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]


def key_id(name: str, typ: int, pub: bytes) -> bytes:
    return hashlib.sha256(name.encode("utf-8") + b"\x0a" + bytes([typ]) + pub).digest()[:4]


def raw_pub(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def build_valid_bundle(bundle_dir: Path, include_tsr: bool = False) -> tuple[Path, bytes]:
    rec_sk = Ed25519PrivateKey.generate()
    rec_pub = raw_pub(rec_sk)
    rec_canon = b'{"action":"allow","id":"receipt-1","version":"1.2"}'
    payload_sha = hashlib.sha256(rec_canon).hexdigest()
    kid = hashlib.sha256(rec_pub).hexdigest()[:16]
    rec_sig = rec_sk.sign(b"nexus-acp/receipt/v1.2\x00" + rec_canon).hex()
    env = {
        "alg": "Ed25519",
        "kid": kid,
        "payloadSha256": payload_sha,
        "publicKeyHex": rec_pub.hex(),
        "signatureHex": rec_sig,
    }
    leaf_bytes = (
        f'{{"alg":"Ed25519","kid":"{kid}","payloadSha256":"{payload_sha}",'
        f'"publicKeyHex":"{rec_pub.hex()}","receipt":'
    ).encode("utf-8") + rec_canon + f',"signatureHex":"{rec_sig}"}}'.encode("utf-8")

    l0 = hashlib.sha256(b"\x00" + leaf_bytes).digest()
    l1 = hashlib.sha256(b"\x00" + b'{"other":true}').digest()
    root = hashlib.sha256(b"\x01" + l0 + l1).digest()
    root_b64 = base64.b64encode(root).decode("ascii")

    origin = "nexus-zt.log/0123456789abcdef0123456789abcdef"
    canonical_body = f"{origin}\n2\n{root_b64}\n".encode("utf-8")

    log_sk = Ed25519PrivateKey.generate()
    log_pub = raw_pub(log_sk)
    log_sig = key_id(origin, 0x01, log_pub) + log_sk.sign(canonical_body)

    ts = 1766680000
    cosig_msg = f"cosignature/v1\ntime {ts}\n".encode("utf-8") + canonical_body
    w1_sk, w2_sk = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    w1_pub, w2_pub = raw_pub(w1_sk), raw_pub(w2_sk)
    w1_pay = key_id("witness-a", 0x04, w1_pub) + struct.pack(">Q", ts) + w1_sk.sign(cosig_msg)
    w2_pay = key_id("witness-b", 0x04, w2_pub) + struct.pack(">Q", ts) + w2_sk.sign(cosig_msg)

    note_text = (
        f"{origin}\n2\n{root_b64}\n\n"
        f"\u2014 {origin} {base64.b64encode(log_sig).decode('ascii')}\n"
        f"\u2014 witness-a {base64.b64encode(w1_pay).decode('ascii')}\n"
        f"\u2014 witness-b {base64.b64encode(w2_pay).decode('ascii')}\n"
    )
    policy = {
        "policy_version": 1,
        "logs": [
            {
                "origin": origin,
                "key_id": key_id(origin, 0x01, log_pub).hex(),
                "public_key": log_pub.hex(),
            }
        ],
        "witnesses": [
            {"name": "witness-a", "operator": "op-a", "vkey": w1_pub.hex()},
            {"name": "witness-b", "operator": "op-b", "vkey": w2_pub.hex()},
        ],
    }

    bundle_dir.mkdir(parents=True, exist_ok=True)
    (bundle_dir / "checkpoint.json").write_text(
        json.dumps({"tree_size": 2, "root": root.hex(), "leaf_index": 0}) + "\n", encoding="utf-8"
    )
    (bundle_dir / "root.bin").write_bytes(root)
    (bundle_dir / "checkpoint.note").write_text(note_text, encoding="utf-8", newline="")
    (bundle_dir / "receipt.canonical.json").write_bytes(rec_canon)
    (bundle_dir / "receipt.envelope.json").write_text(json.dumps(env) + "\n", encoding="utf-8")
    (bundle_dir / "receipt.leaf.canonical.json").write_bytes(leaf_bytes)
    (bundle_dir / "inclusion-proof.txt").write_text(l1.hex() + "\n", encoding="utf-8")
    if include_tsr:
        (bundle_dir / "token-1.tsr").write_bytes(b"\x30\x03\x02\x01\x00")
    pol_path = bundle_dir / "policy.json"
    pol_path.write_text(json.dumps(policy), encoding="utf-8")
    return pol_path, l1


def run_case(name: str, cmd: list[str], bundle: Path, policy: Path, want_rc: int, check_fn) -> bool:
    res = subprocess.run([*cmd, str(bundle), "--policy", str(policy), "--json"], capture_output=True, text=True, encoding="utf-8")
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        print(f"FAIL [{name}]: bad JSON stdout={res.stdout!r} stderr={res.stderr!r} ({exc})")
        return False
    if res.returncode != want_rc or not check_fn(data):
        print(f"FAIL [{name}]: rc={res.returncode} (want {want_rc}) data={data}")
        return False
    return True


def verify_client(name: str, base_cmd: list[str]) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)

        b_ok = t / "ok"
        p_ok, l1 = build_valid_bundle(b_ok, include_tsr=False)
        ok = run_case(f"{name}/valid", base_cmd, b_ok, p_ok, 0, lambda d: d.get("ok") is True and d.get("merkle_verified") is True and d.get("receipt_verified") is True and d.get("tsa_status") == "absent")

        b_tsr = t / "tsr"
        p_tsr, _ = build_valid_bundle(b_tsr, include_tsr=True)
        ok &= run_case(f"{name}/tsr_present", base_cmd, b_tsr, p_tsr, 0, lambda d: d.get("ok") is True and d.get("tsa_status") == "present_unverified")

        b_leaf = t / "bad_leaf"
        p_leaf, _ = build_valid_bundle(b_leaf)
        (b_leaf / "receipt.leaf.canonical.json").write_bytes(b'{"tampered":true}')
        ok &= run_case(f"{name}/tampered_leaf", base_cmd, b_leaf, p_leaf, 10, lambda d: d.get("ok") is False)

        b_proof = t / "bad_proof"
        p_proof, _ = build_valid_bundle(b_proof)
        (b_proof / "inclusion-proof.txt").write_text(("00" * 32) + "\n", encoding="utf-8")
        ok &= run_case(f"{name}/tampered_proof", base_cmd, b_proof, p_proof, 10, lambda d: d.get("ok") is False)

        b_fmt = t / "bad_fmt"
        p_fmt, _ = build_valid_bundle(b_fmt)
        (b_fmt / "inclusion-proof.txt").write_text("NOT_HEX\n", encoding="utf-8")
        ok &= run_case(f"{name}/bad_proof_fmt", base_cmd, b_fmt, p_fmt, 4, lambda d: d.get("ok") is False)

        b_rec = t / "bad_rec"
        p_rec, _ = build_valid_bundle(b_rec)
        (b_rec / "receipt.canonical.json").write_bytes(b'{"action":"deny","id":"receipt-1","version":"1.2"}')
        ok &= run_case(f"{name}/tampered_receipt", base_cmd, b_rec, p_rec, 10, lambda d: d.get("ok") is False)

        b_miss = t / "miss_proof"
        p_miss, _ = build_valid_bundle(b_miss)
        (b_miss / "inclusion-proof.txt").unlink()
        ok &= run_case(f"{name}/missing_proof", base_cmd, b_miss, p_miss, 4, lambda d: d.get("ok") is False)

        if ok:
            print(f"PASS [{name}]: 7/7 bundle verification cases matched")
        return ok


def java_cmd() -> list[str] | None:
    thin_jar = ROOT / "java" / "target" / "d2note-verify-1.0.0.jar"
    if shutil.which("mvn") and thin_jar.exists():
        tmp_cp = Path("/tmp/d2note-java.cp") if os.name != "nt" else ROOT / "java" / "target" / "runtime.cp"
        subprocess.run(
            ["mvn", "-q", "-f", str(ROOT / "java" / "pom.xml"), "dependency:build-classpath", f"-Dmdep.outputFile={tmp_cp}"],
            check=True,
        )
        cp = tmp_cp.read_text(encoding="utf-8").strip()
        sep = ";" if os.name == "nt" else ":"
        return ["java", "-cp", f"{thin_jar}{sep}{cp}", "com.jsonetech.d2note.Main"]
    return None


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "windows"
    ok = True
    if mode == "windows":
        go_bin = ROOT / "testdata" / "verify-d2-go.exe"
        subprocess.run(["go", "build", "-o", str(go_bin), "./cmd/verify-d2"], cwd=ROOT, check=True)
        try:
            ok &= verify_client("go", [str(go_bin)])
            ok &= verify_client("typescript", ["node", str(ROOT / "typescript" / "dist" / "cli.js")])
            ok &= verify_client("python", [sys.executable, "-m", "d2note"])
            ok &= verify_client(
                "csharp",
                ["dotnet", "run", "--project", str(ROOT / "csharp" / "D2Note.Verify.csproj"), "--no-build", "--"],
            )
        finally:
            if go_bin.exists():
                go_bin.unlink()
    elif mode == "wsl":
        c_bin = os.environ.get("D2NOTE_C_BIN", "/tmp/d2note-c-build/verify-d2")
        swift_bin = os.environ.get("D2NOTE_SWIFT_BIN", "/tmp/d2note-swift-build/debug/verify-d2")
        ok &= verify_client("c", [c_bin])
        ok &= verify_client("swift", [swift_bin])
        jcmd = java_cmd()
        if jcmd:
            ok &= verify_client("java", jcmd)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
