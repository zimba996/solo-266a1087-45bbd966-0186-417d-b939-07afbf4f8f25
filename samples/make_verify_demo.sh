#!/usr/bin/env bash
# Build the fixtures for the read-only symbol-verification API demo.
#
# Produces under samples/build/verify_demo/ (inside BUILD_ROOT):
#   bigdebug.a      real gcc/ar library: one object carrying a ~4 MiB added
#                   .debug_demo_bulk debug section + real -g DWARF, plus two
#                   records whose member name is the identical basename
#                   "util.o" (d1/util.o and d2/util.o) defining vd_shared
#   indexdemo.a     two small objects (idx_target_sym / idx_other_sym)
#   truncbase.a     two small objects (trunc_ok_sym / trunc_lost_sym)
#   symbase.a       one object (cross_sym)
#   thin_demo.a     a GNU THIN archive (used to show the API rejects thin
#                   input with a structured 422)
# and, via tools/make_verify_fixtures.py:
#   index_bad.a / index_dangling.a / truncated.a / symtab_cross.a + manifest
#
# Safe to re-run: the output directory is removed and rebuilt.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SRC="$REPO_ROOT/samples/src/verify"
TOOLS="$REPO_ROOT/samples/tools"
OUT="$REPO_ROOT/samples/build/verify_demo"

CC_BIN="${CC:-gcc}"
AR_BIN="${AR:-ar}"
NM_BIN="${NM:-nm}"
OBJCOPY_BIN="${OBJCOPY:-objcopy}"
BULK_BYTES="${VERIFY_BULK_BYTES:-4194304}"  # 4 MiB large debug section

echo "==> toolchain: $($CC_BIN --version | head -1) / $($AR_BIN --version | head -1)"
command -v "$OBJCOPY_BIN" >/dev/null || { echo "objcopy is required (binutils)"; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/d1" "$OUT/d2"

compile() { # src-name out-relative
    "$CC_BIN" -std=c11 -O0 -g -Wall -Wextra -c "$SRC/$1" -o "$OUT/$2"
}

echo "==> compiling demo objects with -g"
compile vd_big.c          bigdebug.o
compile vd_d1.c           d1/util.o
compile vd_d2.c           d2/util.o
compile vd_idx_alpha.c    idx_alpha.o
compile vd_idx_beta.c     idx_beta.o
compile vd_trunc_t0.c     trunc_t0.o
compile vd_trunc_t1.c     trunc_t1.o
compile vd_cross.c        cross.o

echo "==> attaching a ${BULK_BYTES}-byte .debug_demo_bulk section to bigdebug.o"
python3 - "$OUT/debug_bulk.bin" "$BULK_BYTES" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1]); n = int(sys.argv[2])
pat = b"FW-VERIFY-DEBUG-BULK-0123456789ABCDEF\n"
with p.open("wb") as f:
    chunk = (pat * (len(pat) * 64))[: 1 << 20]
    written = 0
    while written < n:
        w = min(len(chunk), n - written)
        f.write(chunk[:w]); written += w
PY
"$OBJCOPY_BIN" --add-section ".debug_demo_bulk=$OUT/debug_bulk.bin" \
    "$OUT/bigdebug.o" "$OUT/bigdebug_bulk.o"
mv "$OUT/bigdebug_bulk.o" "$OUT/bigdebug.o"

echo "==> creating normal (fat) GNU archives"
# Run inside OUT with relative member paths: GNU ar stores fat members by
# basename (so d1/util.o and d2/util.o become two records both named util.o),
# while the symbol index keeps distinct member-header offsets.
(
    cd "$OUT"
    "$AR_BIN" rc bigdebug.a    bigdebug.o d1/util.o d2/util.o
    "$AR_BIN" rc indexdemo.a   idx_alpha.o idx_beta.o
    "$AR_BIN" rc truncbase.a   trunc_t0.o trunc_t1.o
    "$AR_BIN" rc symbase.a     cross.o
    "$AR_BIN" rcT thin_demo.a  d1/util.o
)

echo "==> crafting byte-level negative fixtures"
python3 "$TOOLS/make_verify_fixtures.py" --build-root "$OUT"

echo "==> fixture summary"
for f in bigdebug.a indexdemo.a index_bad.a index_dangling.a truncbase.a truncated.a \
         symbase.a symtab_cross.a thin_demo.a verify_fixtures_manifest.json; do
    printf '    %-28s %10s bytes\n' "$f" "$(stat -c%s "$OUT/$f")"
done
echo "==> bigdebug.a members (note the two identical basenames):"
"$AR_BIN" t "$OUT/bigdebug.a" | sed 's/^/      /'
echo "==> bigdebug.a index symbols:"
"$NM_BIN" -s "$OUT/bigdebug.a" | sed 's/^/      /'
echo "==> verify demo fixtures ready under $OUT"
