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


import os
import shutil


def java_cmd() -> list[str] | None:
    java_jar = os.environ.get("D2NOTE_JAVA_JAR")
    if java_jar:
        return ["java", "-jar", java_jar]
    cp_file = os.environ.get("D2NOTE_JAVA_CP_FILE")
    thin_jar = ROOT / "java" / "target" / "d2note-verify-1.0.0.jar"
    if cp_file and thin_jar.exists():
        cp = Path(cp_file).read_text(encoding="utf-8").strip()
        sep = ";" if os.name == "nt" else ":"
        return ["java", "-cp", f"{thin_jar}{sep}{cp}", "com.jsonetech.d2note.Main"]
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
            jcmd = java_cmd()
            if jcmd:
                ok &= verify_client("java", jcmd)
            else:
                print("SKIP [java]: set D2NOTE_JAVA_JAR or D2NOTE_JAVA_CP_FILE (or install mvn)")
        finally:
            if go_bin.exists():
                go_bin.unlink()
    elif mode == "wsl":
        c_bin = os.environ.get("D2NOTE_C_BIN", str(ROOT / "c" / "build" / "verify-d2"))
        swift_bin = os.environ.get(
            "D2NOTE_SWIFT_BIN", str(ROOT / "swift" / ".build" / "debug" / "verify-d2")
        )
        ok &= verify_client("c", [c_bin])
        ok &= verify_client("swift", [swift_bin])
        jcmd = java_cmd()
        if jcmd:
            ok &= verify_client("java", jcmd)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
