"""Unit tests for app.verify: budgeted read-only symbol verification.

Format/accounting tests are pure stdlib and always run. The ELF/archive
integration tests build real x86-64 objects with gcc/ar/objcopy when the
toolchain is available (the same baseline as the Docker image).
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.errors import ArchiveFormat, PathSafety, RequestValidation  # noqa: E402
from app.verify import (  # noqa: E402
    BudgetStop,
    CountingReader,
    _merge_ranges,
    verify_symbol,
)

AR_MAGIC = b"!<arch>\n"
END = b"`\n"


def ar_header(name_field: bytes, size: int) -> bytes:
    def field(value: bytes, width: int) -> bytes:
        return value + b" " * (width - len(value))

    return (field(name_field, 16) + field(b"0", 12) + field(b"0", 6)
            + field(b"0", 6) + field(b"644", 8) + field(str(size).encode(), 10) + END)


def build_c(tree: Path, rel_src: str, src: str, rel_obj: str, cc: str = "gcc") -> Path:
    src_path = tree / rel_src
    src_path.parent.mkdir(parents=True, exist_ok=True)
    src_path.write_text(src)
    obj_path = tree / rel_obj
    obj_path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([cc, "-std=c11", "-O0", "-g", "-c", str(src_path), "-o", str(obj_path)],
                   check=True, capture_output=True)
    return obj_path


def ar_create(cwd: Path, archive: str, members: list[str], *, thin: bool = False) -> Path:
    args = ["ar", "rcT" if thin else "rc", archive, *members]
    subprocess.run(args, cwd=str(cwd), check=True, capture_output=True)
    return cwd / archive


def patch_index_target(archive: Path, symbol: str, new_target: int) -> int:
    """Patch the big-endian offset word of ``symbol``'s / index entry.

    Returns the absolute offset of the patched offset word.
    """
    data = bytearray(archive.read_bytes())
    assert data[:8] == AR_MAGIC
    # The / symbol table is the first record in archives produced by ar.
    assert data[8:16].rstrip(b" ") == b"/"
    sym_size = int(bytes(data[8 + 48:8 + 58]).decode().strip())
    data_off = 68
    (count,) = struct.unpack_from(">I", data, data_off)
    names_blob = bytes(data[data_off + 4 + 4 * count: data_off + sym_size])
    names = [n.decode() for n in names_blob.split(b"\x00") if n]
    entry = names.index(symbol)
    word_off = data_off + 4 + 4 * entry
    struct.pack_into(">I", data, word_off, new_target)
    archive.write_bytes(bytes(data))
    return word_off


def inflate_symtab_sh_size(archive: Path, new_size_override: int | None = None) -> dict:
    """Inflate the SHT_SYMTAB sh_size of the sole ordinary ELF member."""
    data = bytearray(archive.read_bytes())
    off = 8
    member = None
    while off + 60 <= len(data):
        hdr = bytes(data[off:off + 60])
        name = hdr[:16].rstrip(b" ")
        size = int(hdr[48:58])
        data_off = off + 60
        if name not in (b"/", b"//", b"/SYM64/"):
            member = (off, data_off, size)
            break
        off = data_off + size + (size & 1)
    assert member is not None
    h_off, base, msize = member
    assert bytes(data[base:base + 4]) == b"\x7fELF"
    e_shoff = struct.unpack_from("<Q", data, base + 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", data, base + 58)
    for i in range(e_shnum):
        so = base + e_shoff + i * e_shentsize
        stype = struct.unpack_from("<I", data, so + 4)[0]
        if stype != 2:
            continue
        sh_offset = struct.unpack_from("<Q", data, so + 24)[0]
        size_field = so + 32
        old = struct.unpack_from("<Q", data, size_field)[0]
        new = new_size_override if new_size_override is not None else msize - sh_offset + 4096
        struct.pack_into("<Q", data, size_field, new)
        archive.write_bytes(bytes(data))
        return {"boundary_offset": base + msize, "section_index": i,
                "old_size": old, "new_size": new}
    raise AssertionError("no symtab")


class CountingReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vf-read-"))
        self.f = (self.tmp / "f.bin").open("wb")
        self.f.write(bytes(range(256)) * 4)
        self.f.flush()
        self.fd = os.open(self.tmp / "f.bin", os.O_RDONLY)

    def tearDown(self) -> None:
        os.close(self.fd)
        self.f.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_reads_count_and_repeated_reads_count_twice(self) -> None:
        r = CountingReader(self.fd, limit=10000)
        self.assertEqual(len(r.read_at(0, 64, "a")), 64)
        self.assertEqual(r.bytes_read, 64)
        # Same range again: the repeated transfer is counted again.
        self.assertEqual(len(r.read_at(0, 64, "repeat")), 64)
        self.assertEqual(r.bytes_read, 128)
        self.assertEqual(r.read_calls, 2)
        merged = _merge_ranges(r.intervals)
        self.assertEqual(merged, [[0, 64]])
        self.assertEqual(r.bytes_read - sum(e - s for s, e in merged), 64)

    def test_budget_hard_cap_refuses_overread(self) -> None:
        r = CountingReader(self.fd, limit=100)
        r.read_at(0, 60)
        r.read_at(60, 30)  # total 90
        with self.assertRaises(BudgetStop) as cm:
            r.read_at(90, 30)  # would reach 120 > 100
        self.assertEqual(cm.exception.remaining, 10)
        self.assertEqual(r.bytes_read, 90)  # refused read counted nothing
        # A read that exactly fits is allowed.
        chunk = r.read_at(90, 10)
        self.assertEqual(len(chunk), 10)
        self.assertEqual(r.bytes_read, 100)

    def test_short_read_at_eof_is_counted_actual(self) -> None:
        r = CountingReader(self.fd, limit=10000)
        chunk = r.read_at(1020, 64)  # file is 1024 bytes
        self.assertEqual(len(chunk), 4)
        self.assertEqual(r.bytes_read, 4)


@unittest.skipUnless(shutil.which("gcc") and shutil.which("ar"), "GNU toolchain required")
class VerifyIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="vf-test-"))
        self.root = self.tmp / "build"
        (self.root / "d1").mkdir(parents=True)
        (self.root / "d2").mkdir(parents=True)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _same_name_lib(self) -> Path:
        build_c(self.root, "d1/u.c",
                "int vt_dup(void){return 1;} int vt_d1(void){return 1;}\n",
                "d1/util.o")
        build_c(self.root, "d2/u.c",
                "int vt_dup(void){return 2;} int vt_d2(void){return 2;}\n",
                "d2/util.o")
        # Relative directory args from the build root: GNU ar stores fat
        # members by basename -> two records both named util.o.
        return ar_create(self.root, "lib_same.a", ["d1/util.o", "d2/util.o"])

    def test_same_name_pair_distinguished_by_header_offset(self) -> None:
        lib = self._same_name_lib()
        rep = verify_symbol(self.root, "lib_same.a", "vt_dup", 200_000)
        self.assertTrue(rep["scan_complete"], rep["issues"])
        self.assertEqual(rep["conclusion"]["verdict"], "index_consistent")
        providers = rep["providers"]
        self.assertEqual(len(providers), 2)
        offsets = sorted(p["header_offset"] for p in providers)
        self.assertEqual(len(set(offsets)), 2)
        self.assertTrue(all(p["name"] == "util.o" for p in providers))
        self.assertEqual(rep["conclusion"]["index_header_offsets"], offsets)
        groups = {g["basename"]: g for g in rep["basename_groups"]}
        self.assertIn("util.o", groups)
        self.assertEqual(groups["util.o"]["record_count"], 2)
        # The d1-only / d2-only symbols each resolve to exactly one offset.
        r1 = verify_symbol(self.root, "lib_same.a", "vt_d1", 200_000)
        r2 = verify_symbol(self.root, "lib_same.a", "vt_d2", 200_000)
        self.assertEqual([p["header_offset"] for p in r1["providers"]], [offsets[0]])
        self.assertEqual([p["header_offset"] for p in r2["providers"]], [offsets[1]])

    @unittest.skipUnless(shutil.which("objcopy"), "objcopy required")
    def test_large_debug_section_checked_with_smaller_budget(self) -> None:
        lib = self._same_name_lib()
        build_c(self.root, "big.c",
                "int vt_big_symbol(void){return 7;} int vt_big_helper(int x){return x+1;}\n"
                "int vt_big_symbol2(void){return vt_big_helper(6);}\n",
                "big.o")
        bulk = self.root / "bulk.bin"
        bulk.write_bytes(b"DEBUG-BULK-" * 20_000)  # ~220 KB debug-named payload
        bulked = self.root / "big_bulk.o"
        subprocess.run(["objcopy", "--add-section", f".debug_demo_bulk={bulk}",
                        str(self.root / "big.o"), str(bulked)], check=True, capture_output=True)
        big_lib = self.root / "lib_bigdebug.a"
        subprocess.run(["ar", "rc", str(big_lib), str(bulked),
                        str(self.root / "d1/util.o")], check=True, capture_output=True)
        size = big_lib.stat().st_size
        cap = 32_768  # far smaller than the ~230 KB library
        rep = verify_symbol(self.root, "lib_bigdebug.a", "vt_big_symbol", cap)
        self.assertTrue(rep["scan_complete"], rep["issues"])
        self.assertLessEqual(rep["bytes_read"], cap)
        self.assertLess(cap, size)  # budget is smaller than the library
        self.assertLess(rep["bytes_read"], size / 10)  # seek-skipped bulk
        self.assertEqual(rep["conclusion"]["verdict"], "index_consistent")
        p = rep["providers"][0]
        self.assertEqual(p["elf"]["e_machine"], 62)
        self.assertEqual(p["symbol"]["section_name"], ".text")

    def test_index_non_header_reports_offset_and_preserves_provider(self) -> None:
        lib = self._same_name_lib()
        word_off = patch_index_target(lib, "vt_dup", 999_999)  # beyond EOF
        rep = verify_symbol(self.root, "lib_same.a", "vt_dup", 200_000)
        self.assertTrue(rep["scan_complete"])  # archive layout intact
        iss = next(i for i in rep["issues"] if i["code"] == "index_target_not_member_header")
        self.assertEqual(iss["location"]["offset"], 999_999)
        self.assertEqual(iss["location"]["index_offset_word_archive_offset"], word_off)
        self.assertEqual(rep["conclusion"]["verdict"], "index_corrupt")
        self.assertEqual(rep["conclusion"]["ci_action"], "rebuild_index")
        # ELF ground truth still finds both real providers.
        self.assertEqual(len(rep["providers"]), 2)
        self.assertEqual(rep["conclusion"]["symbol_presence"], "present")

    def test_truncated_archive_marks_cut_and_never_claims_absence(self) -> None:
        lib = self._same_name_lib()
        full = lib.read_bytes()
        # Cut inside the second member payload (second header at offsets[1]).
        r_ok = verify_symbol(self.root, "lib_same.a", "vt_dup", 200_000)
        second_hdr = r_ok["providers"][1]["header_offset"]
        cut = second_hdr + 60 + 80
        cut_lib = self.root / "cut.a"
        cut_lib.write_bytes(full[:cut])
        rep = verify_symbol(self.root, "cut.a", "vt_dup", 200_000)
        self.assertFalse(rep["scan_complete"])
        self.assertEqual(rep["stop_reason"], "corruption")
        iss = next(i for i in rep["issues"] if i["code"] == "archive_member_data_truncated")
        self.assertEqual(iss["location"]["offset"], cut)
        self.assertEqual(rep["conclusion"]["symbol_presence"], "unknown")
        self.assertEqual(rep["conclusion"]["ci_action"],
                         "rerun_with_larger_budget_or_repair")
        self.assertTrue(any(m["header_offset"] == second_hdr
                          and m["check_status"] == "truncated_record"
                          for m in rep["coverage"]["unexamined_members"]))

    def test_symtab_crosses_member_boundary(self) -> None:
        build_c(self.root, "only.c", "int vt_cross(void){return 3;}\n", "only.o")
        lib = ar_create(self.root, "lib_cross.a", ["only.o"])
        info = inflate_symtab_sh_size(lib)
        rep = verify_symbol(self.root, "lib_cross.a", "vt_cross", 200_000)
        self.assertFalse(rep["scan_complete"])
        iss = next(i for i in rep["issues"]
                   if i["code"] == "elf_symtab_crosses_member_boundary")
        self.assertEqual(iss["location"]["offset"], info["boundary_offset"])
        self.assertEqual(iss["location"]["section_index"], info["section_index"])
        self.assertEqual(rep["conclusion"]["verdict"], "inconclusive")

    def test_budget_exhaustion_stops_and_lists_unexamined(self) -> None:
        lib = self._same_name_lib()
        rep = verify_symbol(self.root, "lib_same.a", "vt_dup", 256)
        self.assertTrue(rep["budget_exhausted"])
        self.assertLessEqual(rep["bytes_read"], 256)
        self.assertFalse(rep["scan_complete"])
        self.assertTrue(any(i["code"] == "read_budget_exhausted" for i in rep["issues"]))
        self.assertTrue(rep["coverage"]["unexamined_members"])
        self.assertEqual(rep["conclusion"]["symbol_presence"], "unknown")

    def test_complete_scan_without_symbol_means_recompile(self) -> None:
        lib = self._same_name_lib()
        rep = verify_symbol(self.root, "lib_same.a", "definitely_missing_symbol", 200_000)
        self.assertTrue(rep["scan_complete"], rep["issues"])
        self.assertEqual(rep["conclusion"]["symbol_presence"], "absent")
        self.assertEqual(rep["conclusion"]["verdict"], "symbol_not_provided_by_objects")
        self.assertEqual(rep["conclusion"]["ci_action"], "recompile_objects")

    def test_path_escape_rejected(self) -> None:
        with self.assertRaises(PathSafety):
            verify_symbol(self.root, "../../../../etc/passwd", "x", 1000)

    def test_thin_archive_rejected(self) -> None:
        build_c(self.root, "thin.c", "int vt_thin(void){return 0;}\n", "thin.o")
        thin = ar_create(self.root, "lib_thin.a", ["thin.o"], thin=True)
        with self.assertRaises(ArchiveFormat) as cm:
            verify_symbol(self.root, thin.name, "vt_thin", 200_000)
        self.assertEqual(cm.exception.code, "archive_format_error")
        self.assertEqual(cm.exception.location.get("kind"), "thin")

    def test_bad_parameters(self) -> None:
        lib = self._same_name_lib()
        with self.assertRaises(RequestValidation):
            verify_symbol(self.root, lib.name, "", 1000)
        with self.assertRaises(RequestValidation):
            verify_symbol(self.root, lib.name, "x", 0)
        with self.assertRaises(RequestValidation):
            verify_symbol(self.root, "lib_same.a", "x", "100")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main(verbosity=2)
