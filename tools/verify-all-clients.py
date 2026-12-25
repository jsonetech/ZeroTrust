#!/usr/bin/env python3
"""Cross-client end-to-end CLI verifier for ZeroTrust D2/C2SP clients."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = json.loads((ROOT / "testdata" / "vectors" / "manifest.json").read_text(encoding="utf-8"))


def verify_client(name: str, base_cmd: list[str]) -> bool:
    passed = 0
    cases = MANIFEST["cases"]
    for tc in cases:
        cid = tc["id"]
        with tempfile.TemporaryDirectory() as d:
            note_p = os.path.join(d, "checkpoint.note")
            with open(note_p, "w", encoding="utf-8", newline="") as f:
                f.write(tc["note_text"])
            cmd = [*base_cmd, "--note", note_p, "--json"]
            if tc.get("policy") is not None:
                pol_p = os.path.join(d, "policy.json")
                with open(pol_p, "w", encoding="utf-8") as f:
                    json.dump(tc["policy"], f)
                cmd += ["--policy", pol_p]
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
            try:
                data = json.loads(res.stdout)
            except json.JSONDecodeError as exc:
                print(f"FAIL [{name}] {cid}: invalid JSON stdout={res.stdout!r} stderr={res.stderr!r} ({exc})")
                return False
            want_exit = tc["expect_exit"]
            want_ok = tc["expect_ok"]
            want_status = tc["expect_status"]
            if res.returncode != want_exit or data.get("ok") != want_ok or data.get("status") != want_status:
                print(
                    f"FAIL [{name}] {cid}: got rc={res.returncode} ok={data.get('ok')} status={data.get('status')} "
                    f"msg={data.get('message')!r}; want rc={want_exit} ok={want_ok} status={want_status}"
                )
                return False
            passed += 1
    print(f"PASS [{name}]: {passed}/{len(cases)} CLI e2e cases matched")
    return True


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
        ok &= verify_client("c", ["/tmp/d2note-c-build/verify-d2"])
        ok &= verify_client("swift", ["/tmp/d2note-swift-build2/x86_64-pc-linux-gnu/debug/verify-d2"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
