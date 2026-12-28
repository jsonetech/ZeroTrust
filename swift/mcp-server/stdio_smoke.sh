#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Stdio smoke test for the zerotrust-d2-mcp binary: initialize, tools/list,
# tools/call (fail-closed + explain_verdict), ping, notifications silenced,
# protocol errors, and --parse-only. Exits 0 only when every check passes.
#
# Unlike the C smoke script, JSON key order is not asserted (JSON-RPC does
# not define one; Swift's JSONSerialization does not preserve insertion
# order), so id and result substrings are checked separately.
set -u

BIN="${1:?usage: stdio_smoke.sh <path-to-zerotrust-d2-mcp>}"
failures=0

check() {
    # check <name> <expected-substring> <actual>
    name="$1"
    want="$2"
    got="$3"
    case "$got" in
        *"$want"*) ;;
        *)
            printf 'FAIL: %s: expected substring not found: %s\n' "$name" "$want" >&2
            printf '  got: %s\n' "$got" >&2
            failures=$((failures + 1))
            ;;
    esac
}

# --parse-only self-test (valid + invalid key).
"$BIN" --trusted-key 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 --parse-only >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ]; then
    printf 'FAIL: parse_only_valid_key: exit %s\n' "$rc" >&2
    failures=$((failures + 1))
fi
"$BIN" --trusted-key zz 2>/dev/null
rc=$?
if [ "$rc" -ne 2 ]; then
    printf 'FAIL: parse_only_invalid_key: exit %s (want 2)\n' "$rc" >&2
    failures=$((failures + 1))
fi

# One serve round-trip.
OUT=$(printf '%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
    '{"jsonrpc":"2.0","id":2,"method":"ping"}' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/list"}' \
    '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"verify_d2","arguments":{"bundle_dir":"/nonexistent-bundle"}}}' \
    '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"explain_verdict","arguments":{"exit_code":17}}}' \
    'this is not json' \
    '{"jsonrpc":"2.0","id":6,"method":"no/such/method"}' \
    | "$BIN")

lines=$(printf '%s\n' "$OUT" | wc -l | tr -d ' ')
if [ "$lines" -ne 7 ]; then
    printf 'FAIL: response_count: got %s lines, want 7 (notification must be silenced)\n' "$lines" >&2
    printf '%s\n' "$OUT" >&2
    failures=$((failures + 1))
fi

check initialize_protocol '2024-11-05' "$OUT"
check initialize_serverinfo 'zerotrust-d2-mcp' "$OUT"
check ping_id '"id":2' "$OUT"
check ping_result '"result":{}' "$OUT"
check tools_list_names '"verify_d2"' "$OUT"
check tools_list_names '"verify_evidence_pack"' "$OUT"
check tools_list_names '"explain_verdict"' "$OUT"
check verify_d2_fail_closed 'checkpoint.json not readable' "$OUT"
# The tool payload is nested JSON inside content[0].text, so the quotes of
# its "exit_code":3 member are escaped in the response.
check verify_d2_fail_closed 'exit_code\":3' "$OUT"
check explain_verdict_17 '17' "$OUT"
check parse_error '-32700' "$OUT"
check unknown_method '-32601' "$OUT"

# stdout must start with raw JSON, no UTF-8 BOM.
FIRST=$(printf '%s\n' "$OUT" | head -c 3 | od -An -tx1 | tr -d ' \n')
if [ "$FIRST" = "efbbbf" ]; then
    printf 'FAIL: no_bom: stdout starts with a UTF-8 BOM\n' >&2
    failures=$((failures + 1))
fi

if [ "$failures" -ne 0 ]; then
    printf 'stdio smoke: %d failure(s)\n' "$failures" >&2
    exit 1
fi
printf 'stdio smoke: all checks passed\n'
exit 0
