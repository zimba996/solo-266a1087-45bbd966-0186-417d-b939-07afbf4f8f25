#!/usr/bin/env bash
# API examples for the read-only symbol-verification endpoint.
#
# Prerequisites:
#   1. bash samples/make_verify_demo.sh        # builds samples/build/verify_demo/*
#   2. the API running with BUILD_ROOT=samples/build, e.g.
#        BUILD_ROOT=$PWD/samples/build PYTHONPATH=service \
#          python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000
#      (or `bash scripts/verify_symbol_host.sh`, which starts the server and
#       runs the full assertion demo instead of these curl examples)
#
# Usage: bash samples/examples/verify_symbol_curl.sh [BASE_URL]
#
# Every call is read-only and returns a JSON diagnostic report (HTTP 200)
# even when the archive is corrupt or the budget is exhausted; request-level
# problems (path escape, thin archive, bad parameters) return the 4xx envelope.
set -euo pipefail

BASE_URL="${1:-http://127.0.0.1:8000}"
API="$BASE_URL/api/v1/verify-symbol"
PY="${PYTHON:-python3}"

show() { # title ; remaining args are curl args
  local title="$1"; shift
  echo
  echo "========================================================================"
  echo "==> $title"
  echo "========================================================================"
  curl -sS "$@" | "$PY" -m json.tool
}

echo "==> health"
curl -sS "$BASE_URL/healthz" | "$PY" -m json.tool

# 1) Big debug library: 4.2 MB archive with a ~4 MiB debug section; the verifier
#    seeks over the debug bulk and reads only a few KB. Budget 64 KiB < lib size.
show "1. big-debug lib, symbol vd_big_symbol, budget 64 KiB (expect complete, index_consistent)" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/bigdebug.a","symbol":"vd_big_symbol","max_bytes":65536}'

# 2) Same basename "util.o" in two records (d1/ and d2/): two providers at
#    distinct member-header offsets 4197730 / 4200726 (offsets depend on the
#    build; read them from the report's providers[].header_offset).
show "2. same-name objects: vd_shared is provided by TWO util.o records (offset-disambiguated)" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/bigdebug.a","symbol":"vd_shared","max_bytes":65536}'

# 3) GET variant (handy for browser/CI one-liners; query parameters only).
show "3. GET variant of the big-debug check" \
  "$API?archive=verify_demo%2Fbigdebug.a&symbol=vd_big_symbol&max_bytes=65536"

# 4) Index corruption: the index offset word for idx_target_sym was patched to
#    offset 88 (inside the name blob). Expect issue
#    index_target_not_member_header @offset 88 and verdict rebuild_index, while
#    providers still lists the real member at offset 110.
show "4. corrupted index points at non-member-header offset 88 -> rebuild index" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/index_bad.a","symbol":"idx_target_sym","max_bytes":200000}'

# 5) Index dangling past EOF (patched target 6030 in a 5774-byte archive).
show "5. index offset beyond EOF -> index_target_not_member_header @offset 6030" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/index_dangling.a","symbol":"idx_target_sym","max_bytes":200000}'

# 6) Truncated archive cut at offset 3116 inside the second member. Expect
#    scan_complete=false, archive_member_data_truncated @offset 3116 and
#    conclusion.symbol_presence="unknown" (absence is never claimed early).
show "6. truncated archive (cut @3116) for trunc_lost_sym -> incomplete/unknown" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/truncated.a","symbol":"trunc_lost_sym","max_bytes":200000}'

#    The earlier member's symbol is still verified and preserved:
show "6b. same truncated archive, earlier symbol trunc_ok_sym -> provider @108 preserved" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/truncated.a","symbol":"trunc_ok_sym","max_bytes":200000}'

# 7) ELF .symtab sh_size inflated past the member boundary (boundary @2898).
show "7. symbol table crosses member boundary -> elf_symtab_crosses_member_boundary @2898" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/symtab_cross.a","symbol":"cross_sym","max_bytes":200000}'

# 8) Budget exhaustion: cap 768 bytes stops the scan inside the big member's
#    section headers; bytes_read <= 768 and unexamined members are listed.
show "8. tiny budget 768 -> read_budget_exhausted, incomplete, unexamined ranges" \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/bigdebug.a","symbol":"vd_big_symbol","max_bytes":768}'

# 9) Request-level errors use the unified 4xx envelope.
echo
echo "========================================================================"
echo "==> 9a. thin archive is outside this API's contract -> 422 archive_format_error"
echo "========================================================================"
curl -sS -o /tmp/verify_thin.json -w 'HTTP %{http_code}\n' \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"verify_demo/thin_demo.a","symbol":"vd_shared","max_bytes":200000}'
"$PY" -m json.tool /tmp/verify_thin.json

echo
echo "========================================================================"
echo "==> 9b. path escape outside BUILD_ROOT -> 422 path_outside_build_root"
echo "========================================================================"
curl -sS -o /tmp/verify_escape.json -w 'HTTP %{http_code}\n' \
  -X POST "$API" -H 'Content-Type: application/json' \
  -d '{"archive":"../../../../etc/passwd","symbol":"x","max_bytes":1000}'
"$PY" -m json.tool /tmp/verify_escape.json

echo
echo "All curl examples completed against $BASE_URL"
