"""Read-only, byte-budgeted symbol verification for normal GNU ``.a`` archives.

Firmware CI uses this when the linker reports an undefined symbol from a static
library: it has to decide whether the archive's symbol *index* is stale/corrupt
(``ranlib`` / ``ar -s`` -> rebuild index) or the member objects genuinely do
not define the symbol (recompile objects / fix sources).

The verifier compares two independent grounds for one queried symbol:

1. the GNU 32-bit ``/`` symbol index (big-endian count, big-endian member
   header offsets, NUL-terminated names in the same order) -- the index says
   which member *header offsets* claim the symbol;
2. the actual x86-64 ELF ``ET_REL`` member symbol tables (ordinary section
   numbers, i.e. ``0 < st_shndx < e_shnum``; the classic gcc/binutils output)
   -- which members really define the symbol with external (GLOBAL/WEAK/
   GNU_UNIQUE) linkage.

Design constraints from the contract:

* The input is a **normal (fat) GNU ar archive** inside ``BUILD_ROOT``. Thin
  archives are rejected with a structured error because their object bytes are
  external and the byte-budget story applies to inline member payloads.
* Every byte read from the archive file goes through :class:`CountingReader`
  (raw ``os.pread``, no buffering, no whole-file ``read``). Repeated reads are
  counted again. A read that would cross ``max_bytes`` raises
  :class:`BudgetStop`; the scan stops, keeps every finding already verified and
  reports byte ranges / members that were not examined.
* Big debug sections are skipped with seeks: only the ELF header, the section
  header table, ``SHT_SYMTAB``/linked string tables and (best effort) the
  section-name table are read. A multi-MB ``.debug_info`` therefore costs only a
  few KB of the read budget.
* Content anomalies (bad index target, truncated record, symbol table crossing
  a member boundary, budget exhaustion) are **findings in the report**, not
  raised exceptions. Only request-level problems (path escape, missing file,
  bad parameters, bad ar magic / thin magic) raise the project's
  :class:`PackagingError` envelope.
* Until the whole archive has been walked and every reachable member checked,
  ``scan_complete`` is false and the verdict for the symbol is ``unknown`` --
  the API never claims the symbol is absent from an incompletely checked
  archive.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import ArchiveFormat, ArchiveMagic, RequestValidation
from .packager import resolve_under_root

AR_MAGIC_FAT = b"!<arch>\n"
AR_MAGIC_THIN = b"!<thin>\n"
HEADER_SIZE = 60
END_MARKER = b"`\n"

SPECIAL_SYMTAB = "/"
SPECIAL_LONGNAMES = "//"
SPECIAL_SYM64 = "/SYM64/"

ELF_MAGIC = b"\x7fELF"
ET_REL = 1
EM_X86_64 = 62
SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2
SHN_XINDEX = 0xFFFF
SHN_LORESERVE = 0xFF00
SHT_SYMTAB = 2
STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2
STB_GNU_UNIQUE = 10

BIND_NAMES = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK", 10: "GNU_UNIQUE"}
TYPE_NAMES = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 5: "COMMON"}

SCHEMA = "fw-symbol-verify/1"

# Diagnosis verdicts / CI actions.
VERDICT_COMPLETE_MATCH = "index_consistent"
VERDICT_INDEX_CORRUPT = "index_corrupt"
VERDICT_INDEX_STALE_MISSING = "index_stale_missing_entry"
VERDICT_INDEX_STALE_SYMBOL = "index_stale_symbol_absent_from_objects"
VERDICT_INDEX_STALE_OFFSET = "index_stale_offset_mismatch"
VERDICT_OBJECTS_LACK_SYMBOL = "symbol_not_provided_by_objects"
VERDICT_INCONCLUSIVE = "inconclusive"

ACTION_REBUILD_INDEX = "rebuild_index"
ACTION_RECOMPILE = "recompile_objects"
ACTION_NONE = "none_archive_index_and_objects_agree"
ACTION_RERUN = "rerun_with_larger_budget_or_repair"


class BudgetStop(Exception):
    """A requested read cannot be served without crossing the byte cap."""

    def __init__(self, offset: int, length: int, remaining: int, stage: str) -> None:
        super().__init__(
            f"read at archive offset {offset} for {length} bytes would cross the "
            f"byte budget (remaining {remaining}); stage={stage}"
        )
        self.offset = offset
        self.length = length
        self.remaining = remaining
        self.stage = stage


class CountingReader:
    """Raw-``pread`` archive reader that counts every byte actually read.

    Using ``os.pread`` on the raw fd avoids Python buffered-I/O read-ahead, so
    the counter reflects exactly the bytes transferred from the archive. The
    same range read twice is counted twice.
    """

    def __init__(self, fd: int, limit: int) -> None:
        self.fd = fd
        self.limit = limit
        self.bytes_read = 0
        self.read_calls = 0
        # One (start, end) interval per served read, including overlaps/dups.
        self.intervals: list[tuple[int, int]] = []

    def read_at(self, offset: int, length: int, stage: str = "") -> bytes:
        if length < 0:
            raise ValueError(f"negative read length {length} at offset {offset}")
        if length == 0:
            return b""
        if self.bytes_read + length > self.limit:
            raise BudgetStop(offset, length, self.limit - self.bytes_read, stage)
        chunk = os.pread(self.fd, length, offset)
        self.read_calls += 1
        n = len(chunk)
        self.bytes_read += n
        self.intervals.append((offset, offset + n))
        return chunk


@dataclass
class _Scan:
    path: Path
    symbol: str
    limit: int
    file_size: int
    reader: CountingReader
    issues: list[dict[str, Any]] = field(default_factory=list)
    members: list[dict[str, Any]] = field(default_factory=list)
    headers_by_offset: dict[int, dict[str, Any]] = field(default_factory=dict)
    # GNU index target header offset -> all symbol names the index maps there.
    index_map: dict[int, list[str]] = field(default_factory=dict)
    providers: list[dict[str, Any]] = field(default_factory=list)
    index: dict[str, Any] = field(default_factory=dict)
    long_names: dict[int, str] = field(default_factory=dict)
    walk_complete: bool = False
    stop_reason: str | None = None  # "budget" | "corruption"
    stop_offset: int | None = None
    budget_issue: dict[str, Any] | None = None


def _issue(
    code: str,
    message: str,
    *,
    offset: int | None = None,
    severity: str = "error",
    **location: Any,
) -> dict[str, Any]:
    loc: dict[str, Any] = {"type": "archive_offset"}
    if offset is not None:
        loc["offset"] = offset
    loc.update(location)
    return {"code": code, "severity": severity, "message": message, "location": loc}


def _merge_ranges(intervals: list[tuple[int, int]]) -> list[list[int]]:
    if not intervals:
        return []
    ordered = sorted(intervals)
    merged: list[list[int]] = []
    cur_s, cur_e = ordered[0]
    for s, e in ordered[1:]:
        if s <= cur_e:
            cur_e = max(cur_e, e)
        else:
            merged.append([cur_s, cur_e])
            cur_s, cur_e = s, e
    merged.append([cur_s, cur_e])
    return merged


def _complement(ranges: list[list[int]], size: int) -> list[list[int]]:
    out: list[list[int]] = []
    cur = 0
    for s, e in ranges:
        if s > cur:
            out.append([cur, min(s, size)])
        cur = max(cur, e)
    if cur < size:
        out.append([cur, size])
    return out


def _cstring(buf: bytes, offset: int) -> str:
    end = buf.find(b"\x00", offset)
    if end == -1:
        end = len(buf)
    return buf[offset:end].decode("utf-8", errors="replace")


def _decode_long_table(payload: bytes) -> dict[int, str]:
    """Decode a GNU ``//`` long-name table (``name/\\n`` entries).

    Keys are byte offsets inside the table payload (the numbers used by
    ``/offset`` name references). Tolerates bare newline/NUL termination.
    """
    table: dict[int, str] = {}
    p = 0
    n = len(payload)
    while p < n:
        term = payload.find(b"/\n", p)
        if term == -1:
            term_nl = payload.find(b"\n", p)
            term_nul = payload.find(b"\x00", p)
            candidates = [x for x in (term_nl, term_nul) if x != -1]
            if not candidates:
                table[p] = payload[p:].decode("utf-8", errors="replace")
                break
            end = min(candidates)
            table[p] = payload[p:end].decode("utf-8", errors="replace")
            p = end + 1
            continue
        table[p] = payload[p:term].decode("utf-8", errors="replace")
        p = term + 2
    return table


def _parse_decimal_field(raw: bytes, field_offset: int, field_name: str) -> int:
    text = raw.decode("ascii", errors="replace").strip()
    if not text.isdigit():
        raise ValueError(f"{field_name} field {raw!r} at archive offset {field_offset} is not decimal")
    return int(text)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def verify_symbol(
    build_root: str | Path,
    archive_path: str | Path,
    symbol: str,
    max_bytes: int,
) -> dict[str, Any]:
    """Verify ``symbol`` in a normal GNU ``.a`` under ``build_root``.

    Returns a JSON-serializable report. Content/corruption/budget problems are
    carried in the report (with byte positions and preserved findings); only
    request-level problems raise :class:`PackagingError`.
    """
    root = Path(build_root)
    if not root.is_dir():
        raise RequestValidation(
            f"configured BUILD_ROOT does not exist or is not a directory: {root}",
            location={"type": "build_root", "path": str(root)},
        )

    resolved = resolve_under_root(root, str(archive_path), what="archive")
    if not resolved.is_file():
        raise RequestValidation(
            f"archive does not exist or is not a regular file: {resolved}",
            location={"type": "path", "path": str(resolved)},
        )

    if not isinstance(symbol, str) or not symbol:
        raise RequestValidation("symbol must be a non-empty string")
    if "\x00" in symbol:
        raise RequestValidation("symbol contains a NUL byte")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise RequestValidation("max_bytes must be a positive integer")
    if max_bytes > 10**12:
        raise RequestValidation("max_bytes is unreasonably large (limit 10^12)")

    fd = os.open(resolved, os.O_RDONLY)
    try:
        file_size = os.fstat(fd).st_size
        reader = CountingReader(fd, max_bytes)
        scan = _Scan(
            path=resolved,
            symbol=symbol,
            limit=max_bytes,
            file_size=file_size,
            reader=reader,
            index={
                "present": False,
                "header_offset": None,
                "data_offset": None,
                "symbol_count": None,
                "entries_total": 0,
                "query_entries": [],
                "complete": False,
                "parse_error": None,
            },
        )
        verifier = _Verifier(scan)
        report = verifier.run()
    finally:
        os.close(fd)
    return report


class _Verifier:
    def __init__(self, scan: _Scan) -> None:
        self.s = scan
        self.r = scan.reader

    # -- top-level orchestration -------------------------------------------

    def run(self) -> dict[str, Any]:
        s = self.s
        # Magic (8 bytes). A budget stop here yields an incomplete report.
        magic = b""
        try:
            magic = self.r.read_at(0, len(AR_MAGIC_FAT), "archive magic")
        except BudgetStop as exc:
            self._record_budget_stop(exc, stage="archive magic")
            magic = b""

        if not s.budget_issue and (len(magic) < 8 or magic != AR_MAGIC_FAT):
            if magic == AR_MAGIC_THIN or (len(magic) >= 8 and magic[:8] == AR_MAGIC_THIN):
                raise ArchiveFormat(
                    "verify-symbol only accepts a normal (fat) GNU ar archive; "
                    f"{s.path} is a thin archive (!<thin>). The byte-budget ELF "
                    "verification reads inline member payloads; package the thin "
                    "library first or point this API at the produced normal .a.",
                    location={
                        "type": "path",
                        "path": str(s.path),
                        "offset": 0,
                        "actual_magic_hex": magic[:8].hex(),
                        "kind": "thin",
                    },
                )
            raise ArchiveMagic(
                f"bad ar magic at offset 0 in {s.path}: found {magic[:8]!r} "
                f"(hex {magic[:8].hex()}); expected {AR_MAGIC_FAT!r}",
                location={
                    "type": "path",
                    "path": str(s.path),
                    "offset": 0,
                    "actual_magic_hex": magic[:8].hex(),
                    "actual_magic_ascii": magic[:8].decode("latin-1", errors="replace"),
                    "available_bytes": len(magic),
                },
            )

        if not s.budget_issue:
            self._walk_headers()

        # Resolve display names now that the // table is known (best effort).
        self._resolve_names()

        # Scan every registered ordinary member's ELF tables, in archive order.
        if s.stop_reason != "budget":
            self._scan_members()

        # Classify index query targets (probing bad/unwalked targets).
        self._classify_index_targets()

        # Build cross-check differences + verdict.
        comparison = self._compare()

        coverage = self._build_coverage()
        scan_complete = self._compute_completeness()

        presence = "unknown"
        if scan_complete:
            presence = "present" if s.providers else "absent"
        verdict, action, message = self._diagnose(scan_complete, comparison)

        read_ranges = _merge_ranges(self.r.intervals)
        unique_bytes = sum(e - st for st, e in read_ranges)

        basename_groups = self._basename_groups()

        return {
            "schema": SCHEMA,
            "request": {
                "archive": str(s.path),
                "symbol": s.symbol,
                "max_bytes": s.limit,
            },
            "archive": {
                "path": str(s.path),
                "size_bytes": s.file_size,
                "magic": AR_MAGIC_FAT.decode("ascii"),
                "magic_hex": AR_MAGIC_FAT.hex(),
                "kind": "gnu-fat",
                "index_format": "gnu-32-bit-big-endian",
                "ordinary_member_count": len([m for m in s.members if m.get("special") is None]),
                "special_records": self._special_records(),
            },
            "symbol": s.symbol,
            "scan_complete": scan_complete,
            "status": "complete" if scan_complete else "incomplete",
            "stop_reason": s.stop_reason,
            "budget_exhausted": s.budget_issue is not None,
            "bytes_read": self.r.bytes_read,
            "bytes_read_limit": s.limit,
            "bytes_remaining": max(0, s.limit - self.r.bytes_read),
            "read_call_count": self.r.read_calls,
            "unique_bytes_read": unique_bytes,
            "repeated_read_bytes": max(0, self.r.bytes_read - unique_bytes),
            "index": self._index_report(),
            "index_pointed_members": comparison["index_pointed_members"],
            "providers": s.providers,
            "basename_groups": basename_groups,
            "differences": comparison["differences"],
            "issues": s.issues,
            "coverage": coverage,
            "conclusion": {
                "symbol_presence": presence,
                "verdict": verdict,
                "ci_action": action,
                "message": message,
                "index_header_offsets": sorted(comparison["index_offsets"]),
                "provider_header_offsets": sorted({p["header_offset"] for p in s.providers}),
            },
        }

    # -- archive header walk ------------------------------------------------

    def _record_budget_stop(self, exc: BudgetStop, stage: str) -> None:
        s = self.s
        if s.budget_issue is not None:
            return
        issue = _issue(
            "read_budget_exhausted",
            f"read budget of {s.limit} bytes exhausted at archive offset {exc.offset} "
            f"while {stage}: wanted {exc.length} bytes, {exc.remaining} remained; "
            "scan stopped and later ranges/members were not examined",
            offset=exc.offset,
            stage=stage,
            wanted_length=exc.length,
            remaining_bytes=exc.remaining,
            bytes_read=self.r.bytes_read,
            bytes_read_limit=s.limit,
        )
        s.issues.append(issue)
        s.budget_issue = issue
        s.stop_reason = "budget"
        s.stop_offset = exc.offset

    def _walk_headers(self) -> None:
        s = self.s
        off = len(AR_MAGIC_FAT)
        while off < s.file_size:
            hdr_off = off
            try:
                hdr = self.r.read_at(hdr_off, HEADER_SIZE, "ar member header")
            except BudgetStop as exc:
                self._record_budget_stop(exc, "ar member header")
                return

            if len(hdr) < HEADER_SIZE:
                s.issues.append(
                    _issue(
                        "archive_header_truncated",
                        f"ar member header truncated at archive offset {hdr_off}: "
                        f"need {HEADER_SIZE} bytes, only {len(hdr)} remain before EOF "
                        f"(archive size {s.file_size})",
                        offset=s.file_size,
                        record_start=hdr_off,
                        needed_bytes=HEADER_SIZE,
                        available_bytes=len(hdr),
                        record_stage="header",
                    )
                )
                s.stop_reason = "corruption"
                s.stop_offset = hdr_off
                return

            if hdr[58:60] != END_MARKER:
                s.issues.append(
                    _issue(
                        "archive_bad_end_marker",
                        f"bad ar header end marker at archive offset {hdr_off + 58}: "
                        f"found {hdr[58:60]!r} (hex {hdr[58:60].hex()}), expected {END_MARKER!r}; "
                        "cannot reliably locate the next record",
                        offset=hdr_off + 58,
                        record_start=hdr_off,
                        actual_end_marker_hex=hdr[58:60].hex(),
                    )
                )
                s.stop_reason = "corruption"
                s.stop_offset = hdr_off + 58
                return

            name_field = hdr[0:16]
            try:
                size = _parse_decimal_field(hdr[48:58], hdr_off + 48, "size")
            except ValueError as exc:
                s.issues.append(
                    _issue(
                        "archive_bad_size_field",
                        f"{exc}; cannot skip this record",
                        offset=hdr_off + 48,
                        record_start=hdr_off,
                        actual_size_field=hdr[48:58].decode("ascii", errors="replace"),
                    )
                )
                s.stop_reason = "corruption"
                s.stop_offset = hdr_off + 48
                return

            stripped = name_field.rstrip(b" ")
            special = None
            if stripped == SPECIAL_SYMTAB.encode("ascii"):
                special = SPECIAL_SYMTAB
            elif stripped == SPECIAL_LONGNAMES.encode("ascii"):
                special = SPECIAL_LONGNAMES
            elif stripped == SPECIAL_SYM64.encode("ascii"):
                special = SPECIAL_SYM64

            data_off = hdr_off + HEADER_SIZE
            declared_end = data_off + size
            next_off = declared_end + (size & 1)

            member: dict[str, Any] = {
                "order": None,  # assigned for ordinary members only
                "header_offset": hdr_off,
                "raw_name_field": name_field.decode("ascii", errors="replace"),
                "name": None,
                "name_ref_offset": None,
                "size": size,
                "data_offset": data_off,
                "declared_end": declared_end,
                "next_header_offset": next_off,
                "special": special,
                "truncated_in_file": declared_end > s.file_size,
                "check_status": "pending",
                "elf": None,
                "matches": [],
                "error_codes": [],
            }
            s.headers_by_offset[hdr_off] = member

            if declared_end > s.file_size:
                s.issues.append(
                    _issue(
                        "archive_member_data_truncated",
                        f"ar record at header offset {hdr_off} ({name_field.decode('ascii', 'replace').strip()!r}) "
                        f"declares {size} payload bytes at offset {data_off}, but the archive "
                        f"ends at {s.file_size}: {declared_end - s.file_size} payload byte(s) missing "
                        f"(first missing byte at offset {s.file_size})",
                        offset=s.file_size,
                        record_header_offset=hdr_off,
                        data_offset=data_off,
                        declared_size=size,
                        declared_end=declared_end,
                        available_payload_bytes=max(0, s.file_size - data_off),
                        record_stage="member_data",
                    )
                )
                member["check_status"] = "truncated_record"
                member["error_codes"].append("archive_member_data_truncated")
                s.members.append(member)
                s.stop_reason = "corruption"
                s.stop_offset = s.file_size
                return

            if special == SPECIAL_SYMTAB:
                self._parse_symtab_record(member)
            elif special == SPECIAL_LONGNAMES:
                try:
                    payload = self.r.read_at(data_off, size, "GNU long-name table //")
                except BudgetStop as exc:
                    self._record_budget_stop(exc, "long-name table")
                    return
                s.long_names = _decode_long_table(payload)
            elif special == SPECIAL_SYM64:
                s.issues.append(
                    _issue(
                        "sym64_index_not_supported",
                        "archive contains a GNU 64-bit symbol index (/.SYM64/); this "
                        "verifier implements the GNU 32-bit index contract. Member ELF "
                        "tables are still scanned directly, so actual providers are "
                        "verified; index cross-check is unavailable for this table.",
                        offset=data_off,
                        severity="warning",
                        member_header_offset=hdr_off,
                    )
                )

            if special is None:
                member["order"] = sum(1 for m in s.members if m["special"] is None)
                s.members.append(member)

            off = next_off

        s.walk_complete = True

    def _special_records(self) -> list[dict[str, Any]]:
        out = []
        for m in self.s.headers_by_offset.values():
            if m.get("special"):
                out.append({"header_offset": m["header_offset"], "kind": m["special"]})
        return out

    # -- GNU 32-bit symbol index -------------------------------------------

    def _parse_symtab_record(self, member: dict[str, Any]) -> None:
        s = self.s
        data_off = member["data_offset"]
        size = member["size"]
        idx = s.index
        idx["present"] = True
        idx["header_offset"] = member["header_offset"]
        idx["data_offset"] = data_off

        try:
            payload = self.r.read_at(data_off, size, "GNU 32-bit symbol index /")
        except BudgetStop as exc:
            self._record_budget_stop(exc, "GNU symbol index")
            idx["parse_error"] = "budget_exhausted"
            return

        if len(payload) < 4:
            idx["parse_error"] = "symbol table shorter than 4-byte count"
            s.issues.append(
                _issue(
                    "index_table_truncated",
                    f"GNU symbol table at offset {member['header_offset']} has only "
                    f"{len(payload)} bytes; need the 4-byte symbol count",
                    offset=data_off + len(payload),
                    member_header_offset=member["header_offset"],
                    available_bytes=len(payload),
                )
            )
            return

        (count,) = struct.unpack_from(">I", payload, 0)
        idx["symbol_count"] = count
        array_end = 4 + 4 * count

        offsets: list[int] = []
        array_complete = array_end <= len(payload)
        if array_complete:
            offsets = list(struct.unpack_from(f">{count}I", payload, 4))
        else:
            have = max(0, (len(payload) - 4) // 4)
            offsets = [struct.unpack_from(">I", payload, 4 + 4 * i)[0] for i in range(have)]
            idx["parse_error"] = "offset array truncated"
            s.issues.append(
                _issue(
                    "index_table_truncated",
                    f"GNU symbol table at offset {member['header_offset']} declares {count} "
                    f"symbols; the big-endian offset array needs {array_end} bytes but the "
                    f"table payload is only {len(payload)} bytes ({have} offset words present)",
                    offset=data_off + len(payload),
                    member_header_offset=member["header_offset"],
                    declared_count=count,
                    array_end_relative=array_end,
                    payload_size=len(payload),
                )
            )

        # Sequential NUL-terminated names with their absolute archive offsets.
        names: list[str] = []
        name_offsets: list[int] = []
        pos = min(array_end, len(payload))
        names_complete = True
        while len(names) < count and pos < len(payload):
            end = payload.find(b"\x00", pos)
            if end == -1:
                end = len(payload)
                names_complete = False
            names.append(payload[pos:end].decode("utf-8", errors="replace"))
            name_offsets.append(data_off + pos)
            pos = end + 1
        if len(names) < count:
            names_complete = False
            s.issues.append(
                _issue(
                    "index_table_truncated",
                    f"GNU symbol table at offset {member['header_offset']} declares {count} "
                    f"names but only {len(names)} NUL-terminated name(s) are present; "
                    f"missing name region starts at archive offset {data_off + pos}",
                    offset=data_off + pos,
                    member_header_offset=member["header_offset"],
                    declared_count=count,
                    parsed_names=len(names),
                )
            )

        idx["entries_total"] = min(count, len(offsets), len(names))
        idx["complete"] = array_complete and names_complete and not idx["parse_error"]

        for i, target in enumerate(offsets):
            name = names[i] if i < len(names) else None
            if name is not None:
                # Full map is useful context and mirrors arfmt semantics.
                self.s.index_map.setdefault(target, []).append(name)
            if name == s.symbol:
                entry = {
                    "entry_index": i,
                    "name": name,
                    "name_archive_offset": name_offsets[i] if i < len(name_offsets) else None,
                    "offset_word_archive_offset": data_off + 4 + 4 * i,
                    "target_offset": target,
                    "target_kind": None,
                    "target_member_header_offset": None,
                    "target_name": None,
                    "target_is_special": False,
                    "inside_record": None,
                }
                idx["query_entries"].append(entry)

    def _index_report(self) -> dict[str, Any]:
        idx = self.s.index
        return {
            "present": idx["present"],
            "format": "gnu-32-be" if idx["present"] else None,
            "member_header_offset": idx["header_offset"],
            "data_offset": idx["data_offset"],
            "symbol_count": idx["symbol_count"],
            "entries_parsed": idx["entries_total"],
            "fully_parsed": idx["complete"],
            "parse_error": idx["parse_error"],
            "query_symbol_entry_count": len(idx["query_entries"]),
            "query_entries": idx["query_entries"],
        }

    # -- name decoding ------------------------------------------------------

    def _resolve_names(self) -> None:
        for m in self.s.members:
            raw = m["raw_name_field"].rstrip(" ")
            if raw.startswith("/") and raw != "//" and raw != "/":
                ref = raw[1:]
                if ref.isdigit():
                    off = int(ref)
                    m["name_ref_offset"] = off
                    if off in self.s.long_names:
                        m["name"] = self.s.long_names[off]
                    else:
                        m["name"] = raw
                        self.s.issues.append(
                            _issue(
                                "long_name_ref_unresolved",
                                f"member name reference /{off} at header offset "
                                f"{m['header_offset']} does not resolve into the // long-name table",
                                offset=m["header_offset"],
                                name_reference=off,
                            )
                        )
                else:
                    m["name"] = raw
            else:
                name = raw
                if name.endswith("/"):
                    name = name[:-1]
                m["name"] = name

    # -- ELF member scanning ------------------------------------------------

    def _scan_members(self) -> None:
        for m in self.s.members:
            if m["check_status"] == "truncated_record":
                m["check_status"] = "truncated_record"
                continue
            try:
                self._scan_elf_member(m)
            except BudgetStop as exc:
                self._record_budget_stop(exc, f"ELF member {m.get('name') or m['header_offset']}")
                m["check_status"] = "budget_interrupted"
                m["error_codes"].append("read_budget_exhausted")
                # Remaining members were never reached.
                for later in self.s.members:
                    if later["header_offset"] > m["header_offset"] and later["check_status"] == "pending":
                        later["check_status"] = "not_reached"
                return

    def _member_issue(self, m: dict[str, Any], code: str, message: str, **loc: Any) -> None:
        m["error_codes"].append(code)
        self.s.issues.append(
            _issue(code, message, member_header_offset=m["header_offset"],
                   member_name=m.get("name"), **loc)
        )

    def _read_member(self, m: dict[str, Any], elf_offset: int, length: int, stage: str) -> bytes:
        """Read ``length`` bytes at an ELF-relative offset, clamped to the
        member's declared ar payload span.

        Returns the requested bytes when fully in bounds; raises
        :class:`MemberBoundary` (a content error) when the structure crosses
        the member boundary. A budget stop propagates as :class:`BudgetStop`.
        """
        base = m["data_offset"]
        msize = m["size"]
        if elf_offset < 0 or elf_offset + length > msize:
            raise MemberBoundary(
                offset_abs=base + msize,
                elf_offset=elf_offset,
                length=length,
                member_size=msize,
                stage=stage,
            )
        return self.r.read_at(base + elf_offset, length, stage)

    def _scan_elf_member(self, m: dict[str, Any]) -> None:
        s = self.s
        base = m["data_offset"]
        msize = m["size"]
        name = m.get("name") or f"offset-{m['header_offset']}"

        try:
            eh = self._read_member(m, 0, min(64, msize), "ELF header")
        except MemberBoundary as b:
            self._member_issue(
                m, "elf_header_crosses_member_boundary",
                f"ELF header of member {name!r} at archive offset {base} crosses its "
                f"member boundary at archive offset {b.offset_abs}: ELF needs "
                f"[0,{b.length}) but member size is {msize}",
                offset=b.offset_abs, elf_offset=0, requested_length=b.length,
                member_size=msize,
            )
            m["check_status"] = "error"
            return

        if len(eh) < 16 or eh[:4] != ELF_MAGIC:
            self._member_issue(
                m, "object_not_elf",
                f"member {name!r} at archive offset {base} is not an ELF object: "
                f"magic {eh[:4]!r} (hex {eh[:8].hex()})",
                offset=base, actual_magic_hex=eh[:8].hex(),
            )
            m["check_status"] = "not_elf"
            return

        elf_class = eh[4]
        if elf_class not in (1, 2):
            self._member_issue(m, "object_invalid_elf_class",
                               f"member {name!r}: unsupported ELF class byte {elf_class}",
                               offset=base + 4, elf_class=elf_class)
            m["check_status"] = "error"
            return
        enc = eh[5]
        endian = {1: "<", 2: ">"}.get(enc)
        if endian is None:
            self._member_issue(m, "object_invalid_endian",
                               f"member {name!r}: unsupported ELF data encoding byte {enc}",
                               offset=base + 5, data_encoding=enc)
            m["check_status"] = "error"
            return

        header_len = 64 if elf_class == 2 else 52
        if msize < header_len or len(eh) < header_len:
            self._member_issue(
                m, "elf_header_truncated",
                f"ELF header of {name!r} is truncated: need {header_len} bytes, "
                f"member payload is {msize} bytes (read {len(eh)})",
                offset=base + min(msize, len(eh)), needed_bytes=header_len,
                member_size=msize,
            )
            m["check_status"] = "error"
            return

        e_type, e_machine = struct.unpack_from(endian + "HH", eh, 16)
        if e_type != ET_REL:
            self._member_issue(
                m, "object_not_relocatable",
                f"member {name!r} is ELF e_type={e_type} (expected ET_REL=1); "
                "shared objects/executables are not relocatable archive members",
                offset=base + 16, e_type=e_type, e_machine=e_machine,
                severity="warning",
            )
            m["elf"] = {"elf_class": elf_class, "endian": endian,
                        "e_type": e_type, "e_machine": e_machine}
            m["check_status"] = "not_relocatable"
            return

        if elf_class == 2:
            (e_shoff,) = struct.unpack_from(endian + "Q", eh, 40)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", eh, 58)
            sym_entry_size_expected = 24
            sh_entry_size_expected = 64
        else:
            (e_shoff,) = struct.unpack_from(endian + "I", eh, 32)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(endian + "HHH", eh, 46)
            sym_entry_size_expected = 16
            sh_entry_size_expected = 40

        elf_info: dict[str, Any] = {
            "elf_class": elf_class,
            "endian": "little" if endian == "<" else "big",
            "e_type": e_type,
            "e_machine": e_machine,
            "e_shoff": e_shoff,
            "e_shentsize": e_shentsize,
            "e_shnum": e_shnum,
            "e_shstrndx": e_shstrndx,
            "extended_section_numbering": False,
        }
        m["elf"] = elf_info

        # Extended section numbering (e_shnum==0 / e_shstrndx==SHN_XINDEX) is
        # outside the contracted "ordinary section numbers" input. We still
        # recover the real count from section 0 when possible and flag it.
        real_shnum = e_shnum
        if e_shnum == 0 or e_shstrndx == SHN_XINDEX:
            elf_info["extended_section_numbering"] = True
            try:
                sh0 = self._read_member(m, e_shoff, sh_entry_size_expected, "ELF section 0")
            except MemberBoundary:
                self._member_issue(m, "elf_section_table_crosses_member_boundary",
                                   f"{name!r}: extended section numbering but section 0 "
                                   "is outside the member boundary",
                                   offset=base + msize)
                m["check_status"] = "error"
                return
            if elf_class == 2:
                sh0_size = struct.unpack_from(endian + "Q", sh0, 32)[0]
                sh0_link = struct.unpack_from(endian + "I", sh0, 40)[0]
            else:
                # Elf32_Shdr: sh_offset@16, sh_size@20, sh_link@24.
                sh0_size = struct.unpack_from(endian + "I", sh0, 20)[0]
                sh0_link = struct.unpack_from(endian + "I", sh0, 24)[0]
            if e_shnum == 0:
                real_shnum = sh0_size
            if e_shstrndx == SHN_XINDEX:
                e_shstrndx = sh0_link
            elf_info["real_e_shnum"] = real_shnum
            elf_info["real_e_shstrndx"] = e_shstrndx

        if e_shoff == 0 or real_shnum == 0:
            # No section table: no symbols to provide.
            m["check_status"] = "checked"
            return

        if e_shentsize < sh_entry_size_expected:
            self._member_issue(
                m, "elf_bad_section_entry_size",
                f"{name!r}: e_shentsize={e_shentsize} smaller than the ELF{elf_class} "
                f"section header size {sh_entry_size_expected}",
                offset=base + e_shoff, e_shentsize=e_shentsize,
            )
            m["check_status"] = "error"
            return

        table_len = e_shentsize * real_shnum
        if e_shoff + table_len > msize:
            self._member_issue(
                m, "elf_section_table_crosses_member_boundary",
                f"{name!r}: section header table ({real_shnum} entries × {e_shentsize} bytes "
                f"at ELF offset {e_shoff}, ends at {e_shoff + table_len}) crosses the member "
                f"boundary at archive offset {base + msize} (member size {msize})",
                offset=base + msize,
                elf_section_offset=e_shoff,
                table_end_elf_offset=e_shoff + table_len,
                member_size=msize,
                section_count=real_shnum,
            )
            m["check_status"] = "error"
            return

        sh_bytes = self.r.read_at(base + e_shoff, table_len, f"ELF section headers of {name}")
        sections = [self._parse_shdr(endian, elf_class, sh_bytes, i, e_shentsize)
                    for i in range(real_shnum)]

        # Section-name string table (best effort; only used for annotations).
        shstr: bytes | None = None
        if 0 < e_shstrndx < real_shnum:
            shstr_sec = sections[e_shstrndx]
            if shstr_sec["offset"] + shstr_sec["size"] <= msize and shstr_sec["size"] > 0:
                try:
                    shstr = self.r.read_at(
                        base + shstr_sec["offset"], shstr_sec["size"], "ELF section name strtab")
                except BudgetStop:
                    raise
                except OSError:
                    shstr = None

        def section_name(idx: int) -> str | None:
            if shstr is None or idx >= len(sections):
                return None
            no = sections[idx]["name"]
            if no >= len(shstr):
                return None
            return _cstring(shstr, no) or None

        elf_info["section_count"] = real_shnum

        for si, sec in enumerate(sections):
            if sec["type"] != SHT_SYMTAB:
                continue
            link_idx = sec["link"]
            if link_idx >= real_shnum:
                self._member_issue(
                    m, "elf_symtab_bad_strtab_link",
                    f"{name!r}: SHT_SYMTAB section {si} links to section index {link_idx} "
                    f"which is outside the {real_shnum}-section table",
                    offset=base + e_shoff + si * e_shentsize + 40,
                    section_index=si, link=link_idx,
                )
                m["check_status"] = "error"
                continue

            str_sec = sections[link_idx]
            sym_off, sym_size = sec["offset"], sec["size"]
            ent = sec["entsize"] or sym_entry_size_expected

            if sym_off + sym_size > msize:
                self._member_issue(
                    m, "elf_symtab_crosses_member_boundary",
                    f"{name!r}: symbol table section {si} at ELF offset {sym_off} size {sym_size} "
                    f"ends at {sym_off + sym_size}, crossing the member boundary at archive "
                    f"offset {base + msize} (member size {msize}); the symbol table cannot be "
                    "read within this member record",
                    offset=base + msize,
                    section_index=si,
                    elf_symtab_offset=sym_off,
                    elf_symtab_size=sym_size,
                    table_end_elf_offset=sym_off + sym_size,
                    member_size=msize,
                )
                m["check_status"] = "error"
                continue

            if str_sec["offset"] + str_sec["size"] > msize:
                self._member_issue(
                    m, "elf_strtab_crosses_member_boundary",
                    f"{name!r}: string table section {link_idx} at ELF offset {str_sec['offset']} "
                    f"size {str_sec['size']} crosses the member boundary at archive offset "
                    f"{base + msize}",
                    offset=base + msize,
                    strtab_section_index=link_idx,
                    elf_strtab_offset=str_sec["offset"],
                    elf_strtab_size=str_sec["size"],
                    member_size=msize,
                )
                m["check_status"] = "error"
                continue

            symbuf = self.r.read_at(base + sym_off, sym_size, f"ELF .symtab section {si} of {name}")
            strbuf = self.r.read_at(
                base + str_sec["offset"], str_sec["size"], f"ELF .strtab section {link_idx} of {name}")

            count = sym_size // ent
            fields_needed = 8 if elf_class == 2 else 16  # bytes up to st_shndx
            for i in range(count):
                so = i * ent
                if so + fields_needed > len(symbuf):
                    self._member_issue(
                        m, "elf_symbol_entry_truncated",
                        f"{name!r}: symbol entry {i} at ELF offset {sym_off + so} is truncated "
                        f"(need {fields_needed} bytes, section has {sym_size})",
                        offset=base + sym_off + so, symbol_index=i,
                    )
                    m["check_status"] = "error"
                    continue
                if elf_class == 2:
                    st_name, st_info, _st_other, st_shndx = struct.unpack_from(
                        endian + "IBBH", symbuf, so)
                else:
                    st_name, _v, _sz, st_info, _oth, st_shndx = struct.unpack_from(
                        endian + "IIIBBH", symbuf, so)

                if st_name == 0 or st_name >= len(strbuf):
                    continue
                sym_name = _cstring(strbuf, st_name)
                if not sym_name or sym_name != s.symbol:
                    continue

                bind = st_info >> 4
                st_type = st_info & 0x0F
                entry_abs = base + sym_off + so
                if st_shndx == SHN_UNDEF:
                    continue  # undefined reference -> a consumer, not a provider

                shndx_kind, sec_idx, sec_name = self._classify_shndx(
                    st_shndx, real_shnum, section_name)

                match = {
                    "name": sym_name,
                    "bind": BIND_NAMES.get(bind, f"UNKNOWN({bind})"),
                    "bind_value": bind,
                    "type": TYPE_NAMES.get(st_type, f"UNKNOWN({st_type})"),
                    "st_shndx": st_shndx,
                    "section_number_kind": shndx_kind,
                    "section_index": sec_idx,
                    "section_name": sec_name,
                    "defined_for_external_link": bind in (STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE),
                    "symbol_entry_archive_offset": entry_abs,
                }
                if bind not in (STB_GLOBAL, STB_WEAK, STB_GNU_UNIQUE):
                    # Local symbol with the queried name: not externally visible.
                    continue
                if shndx_kind == "extended_xindex":
                    self._member_issue(
                        m, "extended_symbol_section_index_unsupported",
                        f"{name!r}: queried symbol {sym_name!r} uses st_shndx=SHN_XINDEX; "
                        "resolving its real section requires SHT_SYMTAB_SHNDX, outside the "
                        "ordinary-section-number contract",
                        offset=entry_abs + 6 if elf_class == 2 else entry_abs + 10,
                        symbol_name=sym_name,
                    )
                    m["check_status"] = "error"
                    continue

                m["matches"].append(match)
                self.s.providers.append({
                    "header_offset": m["header_offset"],
                    "member_order": m["order"],
                    "name": m["name"],
                    "basename": Path(m["name"]).name if m["name"] else None,
                    "raw_name_field": m["raw_name_field"].strip(),
                    "data_offset": base,
                    "member_size": msize,
                    "archive_record_span": [m["header_offset"], m["next_header_offset"]],
                    "elf": {k: v for k, v in elf_info.items()},
                    "symbol": match,
                })

        if m["check_status"] == "pending":
            m["check_status"] = "checked"

    def _parse_shdr(self, endian: str, elf_class: int, buf: bytes, i: int,
                    entsize: int) -> dict[str, int]:
        off = i * entsize
        if elf_class == 2:
            name, stype, flags, addr, offset, size, link, info, align, ent = (
                struct.unpack_from(endian + "IIQQQQIIQQ", buf, off))
        else:
            name, stype, flags, addr, offset, size, link, info, align, ent = (
                struct.unpack_from(endian + "IIIIIIIIII", buf, off))
        return {"name": name, "type": stype, "flags": flags, "addr": addr,
                "offset": offset, "size": size, "link": link, "info": info,
                "align": align, "entsize": ent}

    @staticmethod
    def _classify_shndx(st_shndx: int, shnum: int, section_name) -> tuple[str, int | None, str | None]:
        if st_shndx == SHN_ABS:
            return "absolute", None, None
        if st_shndx == SHN_COMMON:
            return "common_tentative", None, None
        if st_shndx == SHN_XINDEX:
            return "extended_xindex", None, None
        if 0 < st_shndx < shnum:
            return "ordinary_section", st_shndx, section_name(st_shndx)
        # Reserved range [SHN_LORESERVE, SHN_XINDEX) and out-of-table values.
        return "reserved_or_out_of_range", st_shndx, None

    # -- index target classification ---------------------------------------

    def _classify_index_targets(self) -> None:
        s = self.s
        for qe in s.index["query_entries"]:
            t = qe["target_offset"]
            hdr = s.headers_by_offset.get(t)
            if hdr is not None:
                if hdr["special"]:
                    qe["target_kind"] = "special_record_header"
                    qe["target_member_header_offset"] = t
                    qe["target_name"] = hdr["special"]
                    qe["target_is_special"] = True
                    self._add_bad_target_issue(qe, reason="points at special record",
                                               actual=f"special {hdr['special']} header")
                else:
                    qe["target_kind"] = "member_header"
                    qe["target_member_header_offset"] = t
                    qe["target_name"] = hdr["name"] or hdr["raw_name_field"].strip()
                qe["inside_record"] = self._record_containing(t)
                continue

            # Not a header we walked. Probe the bytes at the target directly so
            # the error position and reason are precise even for bogus offsets.
            self._probe_target(qe)

    def _record_containing(self, offset: int) -> dict[str, Any] | None:
        best = None
        for m in self.s.headers_by_offset.values():
            if m["header_offset"] <= offset < m["next_header_offset"]:
                if best is None or m["header_offset"] > best["header_offset"]:
                    best = m
        if best is None:
            return None
        return {
            "header_offset": best["header_offset"],
            "name": best.get("name") or best["raw_name_field"].strip(),
            "span": [best["header_offset"], best["next_header_offset"]],
            "role": best["special"] or "ordinary_member",
        }

    def _probe_target(self, qe: dict[str, Any]) -> None:
        s = self.s
        t = qe["target_offset"]
        if t < 0:
            qe["target_kind"] = "non_header"
            self._add_bad_target_issue(qe, reason="negative offset", actual=str(t))
            return
        if t >= s.file_size:
            qe["target_kind"] = "beyond_eof"
            self._add_bad_target_issue(
                qe, reason="offset beyond archive end",
                actual=f"target={t} file_size={s.file_size}")
            return
        try:
            probe = self.r.read_at(t, HEADER_SIZE, "index target header probe")
        except BudgetStop as exc:
            self._record_budget_stop(exc, "index target probe")
            qe["target_kind"] = "probe_budget_stopped"
            return

        if len(probe) < HEADER_SIZE:
            qe["target_kind"] = "non_header"
            self._add_bad_target_issue(
                qe, reason="fewer than 60 bytes at target (EOF)",
                actual=f"only {len(probe)} bytes at offset {t}")
            return
        if probe[58:60] != END_MARKER:
            qe["target_kind"] = "non_header"
            self._add_bad_target_issue(
                qe, reason="bad end marker at target",
                actual=f"end marker bytes {probe[58:60]!r} (hex {probe[58:60].hex()})")
            return
        try:
            size = _parse_decimal_field(probe[48:58], t + 48, "size")
        except ValueError:
            qe["target_kind"] = "non_header"
            self._add_bad_target_issue(qe, reason="unparsable size field at target",
                                       actual=probe[48:58].decode("ascii", "replace"))
            return
        # It really looks like a member header that the sequential walk did not
        # register (walk stopped earlier). Record it as an unwalked header.
        name_field = probe[0:16]
        member = {
            "order": None, "header_offset": t,
            "raw_name_field": name_field.decode("ascii", errors="replace"),
            "name": None, "name_ref_offset": None, "size": size,
            "data_offset": t + HEADER_SIZE, "declared_end": t + HEADER_SIZE + size,
            "next_header_offset": t + HEADER_SIZE + size + (size & 1),
            "special": None, "truncated_in_file": False,
            "check_status": "not_reached", "elf": None, "matches": [], "error_codes": [],
            "probed_only": True,
        }
        s.headers_by_offset[t] = member
        s.members.append(member)
        self._resolve_names()
        qe["target_kind"] = "member_header_unwalked"
        qe["target_member_header_offset"] = t
        qe["target_name"] = member["raw_name_field"].rstrip(b" ").decode("utf-8", "replace")
        qe["inside_record"] = self._record_containing(t)

    def _add_bad_target_issue(self, qe: dict[str, Any], *, reason: str, actual: str) -> None:
        s = self.s
        t = qe["target_offset"]
        inside = self._record_containing(t)
        s.issues.append(
            _issue(
                "index_target_not_member_header",
                f"symbol index entry #{qe['entry_index']} for {s.symbol!r} points to archive "
                f"offset {t}, which is not a valid ar member header ({reason}: {actual}). "
                "The index is stale or corrupt; rebuild the archive index (ranlib/ar -s).",
                offset=t,
                index_entry_index=qe["entry_index"],
                index_offset_word_archive_offset=qe["offset_word_archive_offset"],
                index_name_archive_offset=qe["name_archive_offset"],
                index_symbol=s.symbol,
                target_offset=t,
                failure_reason=reason,
                actual=actual,
                inside_record=inside,
            )
        )

    # -- comparison / diagnosis --------------------------------------------

    def _index_pointed_members(self) -> list[dict[str, Any]]:
        out = []
        seen: set[int] = set()
        for qe in self.s.index["query_entries"]:
            t = qe["target_offset"]
            if t in seen:
                continue
            seen.add(t)
            hdr = self.s.headers_by_offset.get(t)
            out.append({
                "entry_indexes": [e["entry_index"] for e in self.s.index["query_entries"]
                                  if e["target_offset"] == t],
                "target_offset": t,
                "target_kind": qe["target_kind"],
                "header_offset": qe.get("target_member_header_offset"),
                "member_name": qe.get("target_name"),
                "member_size": hdr["size"] if hdr else None,
                "data_offset": hdr["data_offset"] if hdr else None,
                "check_status": hdr["check_status"] if hdr else None,
                "provides_symbol": t in {p["header_offset"] for p in self.s.providers},
                "inside_record": qe.get("inside_record"),
            })
        return out

    def _compare(self) -> dict[str, Any]:
        s = self.s
        provider_offsets = {p["header_offset"] for p in s.providers}
        index_offsets: set[int] = set()
        differences: list[dict[str, Any]] = []

        for qe in s.index["query_entries"]:
            kind = qe["target_kind"]
            t = qe["target_offset"]
            if kind == "member_header":
                index_offsets.add(t)
                if t not in provider_offsets:
                    hdr = s.headers_by_offset.get(t)
                    differences.append({
                        "kind": "index_member_does_not_provide_symbol",
                        "message": (
                            f"index points to member header offset {t} "
                            f"({qe.get('target_name')!r}) for {s.symbol!r}, but that member's "
                            "ELF symbol table does not define the symbol for external linking"),
                        "index_entry_index": qe["entry_index"],
                        "index_offset": t,
                        "member_name": qe.get("target_name"),
                        "member_check_status": hdr["check_status"] if hdr else None,
                        "actual_provider_offsets": sorted(provider_offsets),
                    })
            elif kind in ("member_header_unwalked",):
                index_offsets.add(t)
                differences.append({
                    "kind": "index_target_not_fully_scanned",
                    "message": f"index target {t} looks like a member header but the scan stopped before checking it",
                    "index_entry_index": qe["entry_index"],
                    "index_offset": t,
                })
            else:
                differences.append({
                    "kind": "index_target_not_member_header",
                    "message": f"index entry #{qe['entry_index']} target offset {t} is not a member header",
                    "index_entry_index": qe["entry_index"],
                    "index_offset": t,
                    "target_kind": kind,
                })

        if s.index["present"] and not s.index["query_entries"] and provider_offsets:
            differences.append({
                "kind": "index_missing_symbol_entry",
                "message": (
                    f"the GNU index has no entry for {s.symbol!r}, but ELF scan finds it defined "
                    f"by member(s) at offsets {sorted(provider_offsets)}; the index is stale"),
                "provider_offsets": sorted(provider_offsets),
            })

        if s.index["present"] and s.index["query_entries"] and not provider_offsets \
                and all(q["target_kind"] == "member_header" for q in s.index["query_entries"]):
            differences.append({
                "kind": "index_claims_symbol_but_no_object_provides",
                "message": (
                    f"the index lists {s.symbol!r} at offset(s) "
                    f"{sorted({q['target_offset'] for q in s.index['query_entries']})}, "
                    "but no scanned ELF member defines it"),
            })

        if index_offsets and provider_offsets and index_offsets != provider_offsets:
            differences.append({
                "kind": "index_offset_set_mismatch",
                "message": (
                    f"index member offsets {sorted(index_offsets)} differ from actual provider "
                    f"offsets {sorted(provider_offsets)}; archive layout/index is out of date"),
                "index_offsets": sorted(index_offsets),
                "provider_offsets": sorted(provider_offsets),
            })

        return {
            "index_offsets": index_offsets,
            "index_pointed_members": self._index_pointed_members(),
            "differences": differences,
        }

    def _diagnose(self, complete: bool, comparison: dict[str, Any]) -> tuple[str, str, str]:
        s = self.s
        p_offsets = {p["header_offset"] for p in s.providers}
        i_offsets = comparison["index_offsets"]
        bad_targets = [q for q in s.index["query_entries"]
                       if q["target_kind"] not in ("member_header",)]

        if not complete:
            reasons = []
            if s.budget_issue:
                reasons.append("read budget exhausted")
            if s.stop_reason == "corruption":
                reasons.append("archive structure corruption stopped the walk")
            unreadable = [m for m in s.members
                         if m["check_status"] in ("error", "not_elf", "not_relocatable",
                                                  "truncated_record", "budget_interrupted",
                                                  "not_reached")]
            if unreadable and not s.budget_issue and s.stop_reason != "corruption":
                reasons.append(f"{len(unreadable)} member(s) could not be fully verified")
            if s.index["present"] and not s.index["complete"]:
                reasons.append("GNU symbol index is truncated/malformed")
            return (
                VERDICT_INCONCLUSIVE,
                ACTION_RERUN,
                "scan is incomplete (" + "; ".join(reasons or ["unknown gap"]) +
                "); the symbol must not be declared absent. Inspect the listed error "
                "offsets/unexamined ranges, raise max_bytes for budget stops or repair the "
                "archive, then re-run the verification.",
            )

        if bad_targets:
            return (
                VERDICT_INDEX_CORRUPT,
                ACTION_REBUILD_INDEX,
                "The GNU index points at offsets that are not valid member headers (see "
                "issues with code index_target_not_member_header). The member objects were "
                "still scanned directly; rebuild the archive index with `ranlib <lib>.a` "
                "(or `ar -s <lib>.a`).",
            )

        if s.index["present"] and not s.index["query_entries"] and p_offsets:
            return (
                VERDICT_INDEX_STALE_MISSING,
                ACTION_REBUILD_INDEX,
                f"No index entry for {s.symbol!r}, but {len(p_offsets)} member(s) actually "
                "define it for external linking. The index predates the objects; run "
                "`ranlib`/`ar -s` to rebuild it.",
            )

        if s.index["query_entries"] and not p_offsets:
            return (
                VERDICT_INDEX_STALE_SYMBOL,
                ACTION_REBUILD_INDEX,
                f"The index claims {s.symbol!r} but the pointed members' ELF tables do not "
                "define it (objects were replaced/rebuilt without refreshing the index, or the "
                "index is otherwise stale). Rebuild the index with `ranlib`; if the rebuilt "
                "index still lacks the symbol, recompile the objects.",
            )

        if i_offsets != p_offsets:
            return (
                VERDICT_INDEX_STALE_OFFSET,
                ACTION_REBUILD_INDEX,
                f"Index offsets {sorted(i_offsets)} do not match the actual provider header "
                f"offsets {sorted(p_offsets)} (same-named objects are distinguished by header "
                "offset). Rebuild the index with `ranlib`/`ar -s`.",
            )

        if i_offsets and p_offsets and i_offsets == p_offsets:
            return (
                VERDICT_COMPLETE_MATCH,
                ACTION_NONE,
                f"Index and ELF member tables agree: {s.symbol!r} is provided by member header "
                f"offset(s) {sorted(p_offsets)}. This archive's index and objects are healthy "
                "for the symbol; if the linker still reports it undefined, check the link line "
                "(archive path/order, -L, symbol mangling/version or visibility) rather than "
                "rebuilding the index or objects.",
            )

        # Complete scan, no index claim and no provider.
        if not s.index["present"]:
            return (
                VERDICT_OBJECTS_LACK_SYMBOL,
                ACTION_RECOMPILE,
                f"Archive has no GNU 32-bit symbol index and a full ELF scan found no member "
                f"defining {s.symbol!r}. Rebuild the index with `ranlib` first; if the symbol "
                "is still missing, the objects/sources do not provide it -- recompile with "
                "the correct sources/configuration.",
            )
        return (
            VERDICT_OBJECTS_LACK_SYMBOL,
            ACTION_RECOMPILE,
            f"A full scan of the archive's index and every ELF member found no external "
            f"definition of {s.symbol!r}. Rebuilding the index cannot invent the symbol; "
            "recompile the objects (check the source file, build flags and whether the symbol "
            "is conditionally compiled out).",
        )

    # -- coverage / completeness / grouping ---------------------------------

    def _build_coverage(self) -> dict[str, Any]:
        s = self.s
        read_ranges = _merge_ranges(self.r.intervals)
        not_read = _complement(read_ranges, s.file_size)

        unexamined: list[list[int]] = []
        unexamined_members: list[dict[str, Any]] = []
        for m in s.members:
            status = m["check_status"]
            if status == "checked":
                continue
            span_start = m["header_offset"]
            span_end = min(m["next_header_offset"], s.file_size)
            if status == "truncated_record":
                span_end = s.file_size
            unexamined.append([span_start, max(span_start, span_end)])
            unexamined_members.append({
                "header_offset": m["header_offset"],
                "name": m.get("name") or m["raw_name_field"].strip(),
                "special": m["special"],
                "check_status": status,
                "span": [span_start, max(span_start, span_end)],
                "error_codes": m["error_codes"],
            })
        if s.stop_reason == "corruption" and s.stop_offset is not None:
            unexamined.append([s.stop_offset, s.file_size])

        unexamined_ranges = _merge_ranges([tuple(r) for r in unexamined]) if unexamined else []
        return {
            "read_ranges": read_ranges,
            "not_read_ranges": not_read,
            "unexamined_ranges": unexamined_ranges,
            "unexamined_members": unexamined_members,
            "ordinary_member_count": len([m for m in s.members if m["special"] is None]),
            "members_fully_checked": len([m for m in s.members if m["check_status"] == "checked"]),
        }

    def _compute_completeness(self) -> bool:
        s = self.s
        if s.budget_issue is not None or s.stop_reason is not None:
            return False
        if not s.walk_complete:
            return False
        if s.index["present"] and not s.index["complete"]:
            return False
        for m in s.members:
            if m["check_status"] != "checked":
                return False
        return True

    def _basename_groups(self) -> list[dict[str, Any]]:
        groups: dict[str, list[dict[str, Any]]] = {}
        for p in self.s.providers:
            if p.get("basename"):
                groups.setdefault(p["basename"], []).append(
                    {"header_offset": p["header_offset"], "name": p["name"]})
        # Also group ALL ordinary member basenames so same-name records are
        # visible even when the queried symbol is not shared by them.
        all_names: dict[str, list[dict[str, Any]]] = {}
        for m in self.s.members:
            if m["special"] or not m.get("name"):
                continue
            base = Path(m["name"]).name
            all_names.setdefault(base, []).append(
                {"header_offset": m["header_offset"], "name": m["name"],
                 "check_status": m["check_status"]})
        result = []
        for base, recs in sorted(all_names.items()):
            if len(recs) > 1:
                result.append({
                    "basename": base,
                    "record_count": len(recs),
                    "records": sorted(recs, key=lambda r: r["header_offset"]),
                    "query_provider_offsets": sorted(
                        p["header_offset"] for p in self.s.providers if p.get("basename") == base),
                })
        return result


class MemberBoundary(Exception):
    """An ELF structure would extend past its ar member's declared payload."""

    def __init__(self, *, offset_abs: int, elf_offset: int, length: int,
                 member_size: int, stage: str) -> None:
        super().__init__(
            f"{stage} at ELF offset {elf_offset} length {length} crosses member "
            f"size {member_size} (boundary archive offset {offset_abs})")
        self.offset_abs = offset_abs
