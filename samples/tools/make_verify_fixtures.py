#!/usr/bin/env python3
"""Craft the byte-level negative fixtures for the symbol-verify demo.

Inputs (built by ``samples/make_verify_demo.sh`` with gcc/ar/objcopy) live in
``--build-root`` (default ``samples/build/verify_demo``):

* ``indexdemo.a``   -> ``index_bad.a``      (index offset word repointed into
                      the middle of the symbol-name blob, not a member header)
* ``indexdemo.a``   -> ``index_dangling.a`` (index offset points past EOF)
* ``truncbase.a``   -> ``truncated.a``     (file cut inside the 2nd member)
* ``symbase.a``     -> ``symtab_cross.a``  (ELF .symtab sh_size inflated past
                      the ar member boundary)

Writes ``verify_fixtures_manifest.json`` with the exact crafted byte positions
so the demo driver and tests can assert the reported error offsets.

Only the Python standard library is used; safe to run with ``python3 -I``.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

AR_MAGIC = b"!<arch>\n"
HEADER = 60
END = b"`\n"


def ar_records(data: bytes):
    """Yield dicts for every 60-byte ar record (fat archive layout)."""
    assert data[:8] == AR_MAGIC, "not a normal GNU ar archive"
    off = 8
    while off + HEADER <= len(data):
        hdr = data[off:off + HEADER]
        if hdr[58:60] != END:
            raise ValueError(f"bad end marker at {off + 58}: {hdr[58:60]!r}")
        name_field = hdr[:16]
        size = int(hdr[48:58].decode("ascii").strip())
        data_off = off + HEADER
        yield {
            "header_offset": off,
            "name_field": name_field,
            "name_stripped": name_field.rstrip(b" "),
            "size": size,
            "data_offset": data_off,
            "next_offset": data_off + size + (size & 1),
        }
        off = data_off + size + (size & 1)
    if off != len(data):
        raise ValueError(f"trailing {len(data) - off} bytes after last record")


def find_symtab(data: bytes) -> dict:
    for rec in ar_records(data):
        if rec["name_stripped"] == b"/":
            p = rec["data_offset"]
            (count,) = struct.unpack_from(">I", data, p)
            offsets = list(struct.unpack_from(f">{count}I", data, p + 4))
            names_blob = data[p + 4 + 4 * count: p + rec["size"]]
            names = [n.decode("utf-8", "replace") for n in names_blob.split(b"\x00") if n]
            return {"rec": rec, "count": count, "offsets": offsets, "names": names,
                    "payload_start": p}
    raise ValueError("no GNU / symbol index")


def patch_index_entry_target(src: Path, dst: Path, symbol: str, new_target: int) -> dict:
    data = bytearray(src.read_bytes())
    idx = find_symtab(bytes(data))
    names = idx["names"]
    if symbol not in names:
        raise ValueError(f"symbol {symbol!r} not in {src} index: {names}")
    entry = names.index(symbol)
    word_abs = idx["payload_start"] + 4 + 4 * entry
    old_target = idx["offsets"][entry]
    struct.pack_into(">I", data, word_abs, new_target)
    dst.write_bytes(bytes(data))
    return {
        "archive": dst.name,
        "symbol": symbol,
        "entry_index": entry,
        "offset_word_archive_offset": word_abs,
        "old_target_offset": old_target,
        "bad_target_offset": new_target,
        "archive_size": len(data),
    }


def make_truncated(src: Path, dst: Path) -> dict:
    data = src.read_bytes()
    ordinary = [r for r in ar_records(data) if r["name_stripped"] not in (b"/", b"//", b"/SYM64/")]
    if len(ordinary) < 2:
        raise ValueError(f"{src.name} needs at least 2 ordinary members")
    lost = ordinary[1]
    # Keep the second member's 60-byte header intact, cut 120 bytes into payload.
    cut = lost["data_offset"] + 120
    if cut > len(data):
        cut = len(data) - 1
    dst.write_bytes(data[:cut])
    return {
        "archive": dst.name,
        "cut_offset": cut,
        "lost_member_header_offset": lost["header_offset"],
        "lost_member_data_offset": lost["data_offset"],
        "lost_member_size": lost["size"],
        "ok_member_header_offset": ordinary[0]["header_offset"],
        "source_size": len(data),
    }


def make_symtab_cross(src: Path, dst: Path) -> dict:
    data = bytearray(src.read_bytes())
    ordinary = [r for r in ar_records(bytes(data))
                if r["name_stripped"] not in (b"/", b"//", b"/SYM64/")]
    if len(ordinary) != 1:
        raise ValueError(f"{src.name}: expected exactly 1 ordinary member, got {len(ordinary)}")
    m = ordinary[0]
    base = m["data_offset"]
    msize = m["size"]
    if data[base:base + 4] != b"\x7fELF":
        raise ValueError("member is not ELF")
    elf_class = data[base + 4]
    endian = "<" if data[base + 5] == 1 else ">"
    if elf_class != 2:
        raise ValueError("fixture expects ELF64")
    e_shoff = struct.unpack_from(endian + "Q", data, base + 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from(endian + "HHH", data, base + 58)
    patched = None
    for i in range(e_shnum):
        so = base + e_shoff + i * e_shentsize
        stype = struct.unpack_from(endian + "I", data, so + 4)[0]
        if stype != 2:  # SHT_SYMTAB
            continue
        sh_offset = struct.unpack_from(endian + "Q", data, so + 24)[0]
        sh_size_field = so + 32
        old_size = struct.unpack_from(endian + "Q", data, sh_size_field)[0]
        new_size = msize - sh_offset + 4096  # ends 4096 bytes past member boundary
        struct.pack_into(endian + "Q", data, sh_size_field, new_size)
        patched = {
            "archive": dst.name,
            "symbol": "cross_sym",
            "member_header_offset": m["header_offset"],
            "member_data_offset": base,
            "member_size": msize,
            "boundary_offset": base + msize,
            "symtab_section_index": i,
            "symtab_elf_offset": sh_offset,
            "old_symtab_size": old_size,
            "new_symtab_size": new_size,
        }
        break
    if patched is None:
        raise ValueError("no SHT_SYMTAB found in member")
    dst.write_bytes(bytes(data))
    return patched


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build-root", required=True, type=Path,
                    help="directory containing the good demo .a files")
    args = ap.parse_args()
    root: Path = args.build_root.resolve()
    if not root.is_dir():
        raise SystemExit(f"build root not found: {root}")

    index_src = root / "indexdemo.a"
    trunc_src = root / "truncbase.a"
    sym_src = root / "symbase.a"
    for p in (index_src, trunc_src, sym_src):
        if not p.is_file():
            raise SystemExit(f"missing good library {p}; run make_verify_demo.sh first")

    idx = find_symtab(index_src.read_bytes())
    # Deterministic bogus target inside the index name blob.
    bad_target = idx["payload_start"] + 4 + 4 * idx["count"] + 8
    dangling_target = index_src.stat().st_size + 256

    manifest = {
        "schema": "fw-verify-fixtures/1",
        "build_root": str(root),
        "index_bad": patch_index_entry_target(
            index_src, root / "index_bad.a", "idx_target_sym", bad_target),
        "index_dangling": patch_index_entry_target(
            index_src, root / "index_dangling.a", "idx_target_sym", dangling_target),
        "truncated": make_truncated(trunc_src, root / "truncated.a"),
        "symtab_cross": make_symtab_cross(sym_src, root / "symtab_cross.a"),
    }

    # Snapshot the good same-name / big-debug layout for the demo assertions.
    big = root / "bigdebug.a"
    if big.is_file():
        recs = [r for r in ar_records(big.read_bytes())
                if r["name_stripped"] not in (b"/", b"//", b"/SYM64/")]
        manifest["bigdebug"] = {
            "archive": "bigdebug.a",
            "size_bytes": big.stat().st_size,
            "ordinary_members": [
                {"header_offset": r["header_offset"],
                 "name_field": r["name_stripped"].decode("ascii", "replace"),
                 "size": r["size"]}
                for r in recs
            ],
        }
    thin = root / "thin_demo.a"
    manifest["thin_demo_exists"] = thin.is_file()

    out = root / "verify_fixtures_manifest.json"
    out.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"==> verify fixtures written under {root}")
    for key in ("index_bad", "index_dangling", "truncated", "symtab_cross"):
        print(f"  {key}: {manifest[key]['archive']} -> {json.dumps({k: v for k, v in manifest[key].items() if 'offset' in k or 'cut' in k})}")
    print(f"  manifest: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
