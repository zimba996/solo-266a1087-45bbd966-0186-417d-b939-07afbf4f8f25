#!/usr/bin/env python3
"""Runnable API demo + checker for the read-only symbol verification endpoint.

Drives a LIVE FastAPI service (``POST/GET /api/v1/verify-symbol``) and the
fixtures built by ``samples/make_verify_demo.sh``. It demonstrates, with
assertions and measured numbers:

1. a 4.2 MB library carrying a ~4 MiB debug section is checked COMPLETELY
   reading only a few KB, under a 64 KiB budget that is itself far smaller
   than the library;
2. two records with the identical member name ``util.o`` (from d1/ and d2/)
   are listed as two providers distinguished by member-header offset;
3. an index whose offset word points at a non-member-header / past EOF is
   reported at the exact byte position, with the real ELF provider still
   preserved -> CI action ``rebuild_index``;
4. a truncated archive and an ELF symbol table crossing the member boundary
   produce byte-precise errors, ``scan_complete=false`` and ``unknown``
   presence with unexamined ranges/members;
5. a tiny budget stops the scan and reports the exhausted range;
6. thin input / bad parameters / path escape use the 4xx envelope; the
   service keeps serving afterwards.

Only the Python standard library is used for HTTP/JSON. A JSON report is
written to ``samples/work/verify_symbol_report.json``.

Usage:
    python3 samples/verify_symbol_demo.py [--base-url http://127.0.0.1:8000]
                                          [--skip-build]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

SAMPLES = Path(__file__).resolve().parent
WORK = SAMPLES / "work"
FIX_DIR = SAMPLES / "build" / "verify_demo"
MANIFEST = FIX_DIR / "verify_fixtures_manifest.json"

BIG_BUDGET = 65_536
BUDGET_DEMO_CAP = 768
GENEROUS_CAP = 200_000


@dataclass
class Report:
    checks: list[dict] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    measurements: dict = field(default_factory=dict)

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not ok else ""))
        if not ok:
            self.failures.append(f"{name}: {detail}")
        return ok

    def section(self, title: str) -> None:
        print(f"\n===== {title} =====")


def wait_health(base: str, timeout: int = 90) -> dict:
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base.rstrip("/") + "/healthz", timeout=5) as resp:
                if resp.status == 200:
                    return json.loads(resp.read().decode())
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            last = str(exc)
        time.sleep(1)
    raise RuntimeError(f"service {base} did not become healthy: {last}")


def post_verify(base: str, payload: dict, timeout: int = 120):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        base.rstrip("/") + "/api/v1/verify-symbol", data=data, method="POST",
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except json.JSONDecodeError:
            return exc.code, {"_raw": body}


def get_verify(base: str, archive: str, symbol: str, max_bytes: int, timeout: int = 120):
    q = urllib.parse.urlencode({"archive": archive, "symbol": symbol, "max_bytes": max_bytes})
    url = base.rstrip("/") + "/api/v1/verify-symbol?" + q
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(body)
        except json.JSONDecodeError:
            return exc.code, {"_raw": body}


def issue_codes(report: dict) -> list[str]:
    return [i.get("code") for i in report.get("issues", [])]


def find_issue(report: dict, code: str) -> dict | None:
    for i in report.get("issues", []):
        if i.get("code") == code:
            return i
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default=os.environ.get("API_BASE_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--skip-build", action="store_true",
                    help="do not run samples/make_verify_demo.sh")
    ap.add_argument("--report", default=str(WORK / "verify_symbol_report.json"))
    args = ap.parse_args()

    rep = Report()
    WORK.mkdir(parents=True, exist_ok=True)

    # --- 0. build fixtures ---------------------------------------------------
    rep.section("0. build verify-demo fixtures")
    if not args.skip_build:
        gen = subprocess.run(["bash", str(SAMPLES / "make_verify_demo.sh")],
                             cwd=str(SAMPLES.parent), capture_output=True, text=True, timeout=300)
        if gen.returncode != 0:
            print(gen.stdout[-3000:])
            print(gen.stderr[-3000:])
            rep.check("make_verify_demo.sh", False, gen.stderr[-1000:])
            write_report(rep, args.report)
            return 1
        rep.check("make_verify_demo.sh", True)
    for name in ("bigdebug.a", "indexdemo.a", "index_bad.a", "index_dangling.a",
                 "truncbase.a", "truncated.a", "symbase.a", "symtab_cross.a",
                 "thin_demo.a", "verify_fixtures_manifest.json"):
        rep.check(f"fixture exists: verify_demo/{name}", (FIX_DIR / name).is_file())
    if not MANIFEST.is_file():
        write_report(rep, args.report)
        return 1
    fx = json.loads(MANIFEST.read_text(encoding="utf-8"))
    big_members = fx["bigdebug"]["ordinary_members"]
    big_off = big_members[0]["header_offset"]
    util_offsets = [m["header_offset"] for m in big_members[1:]]
    rep.measurements["util_header_offsets"] = util_offsets

    # --- 1. health -----------------------------------------------------------
    rep.section("1. service health")
    try:
        health = wait_health(args.base_url)
        rep.check("GET /healthz ok", health.get("status") == "ok", json.dumps(health)[:300])
    except Exception as exc:  # noqa: BLE001
        rep.check("service healthy", False, str(exc))
        write_report(rep, args.report)
        return 1

    # --- 2. big debug section vs small budget --------------------------------
    rep.section("2. big debug library fully checked within a budget < library size")
    status, r_big = post_verify(args.base_url, {
        "archive": "verify_demo/bigdebug.a", "symbol": "vd_big_symbol",
        "max_bytes": BIG_BUDGET})
    archive_size = r_big.get("archive", {}).get("size_bytes", fx["bigdebug"]["size_bytes"])
    rep.measurements["bigdebug"] = {
        "archive_size_bytes": archive_size,
        "budget_bytes": BIG_BUDGET,
        "bytes_read": r_big.get("bytes_read"),
        "unique_bytes_read": r_big.get("unique_bytes_read"),
        "read_call_count": r_big.get("read_call_count"),
        "provider_header_offset": (r_big.get("providers") or [{}])[0].get("header_offset"),
    }
    print("  measured:", json.dumps(rep.measurements["bigdebug"], indent=2))
    rep.check("big: HTTP 200 report", status == 200, f"status={status} body={str(r_big)[:300]}")
    rep.check("big: schema", r_big.get("schema") == "fw-symbol-verify/1")
    rep.check("big: scan_complete=true", r_big.get("scan_complete") is True,
              f"status={r_big.get('status')} issues={issue_codes(r_big)}")
    rep.check("big: verdict index_consistent",
              r_big.get("conclusion", {}).get("verdict") == "index_consistent",
              r_big.get("conclusion", {}).get("verdict", ""))
    rep.check("big: CI action none (index/objects agree)",
              r_big.get("conclusion", {}).get("ci_action") == "none_archive_index_and_objects_agree")
    rep.check("big: bytes_read <= budget",
              isinstance(r_big.get("bytes_read"), int) and r_big["bytes_read"] <= BIG_BUDGET,
              f"bytes_read={r_big.get('bytes_read')} budget={BIG_BUDGET}")
    rep.check("big: budget itself smaller than library",
              BIG_BUDGET < archive_size, f"budget={BIG_BUDGET} size={archive_size}")
    rep.check("big: actual bytes read far below library size",
              r_big.get("bytes_read", 10**18) < archive_size)
    providers = r_big.get("providers", [])
    rep.check("big: exactly one ELF provider", len(providers) == 1, f"providers={len(providers)}")
    if providers:
        p0 = providers[0]
        sym = p0.get("symbol", {})
        rep.check("big: provider is the bigdebug.o header offset",
                  p0.get("header_offset") == big_off,
                  f"got {p0.get('header_offset')} want {big_off}")
        rep.check("big: provider is x86-64 ELF64 ET_REL",
                  p0.get("elf", {}).get("elf_class") == 2
                  and p0.get("elf", {}).get("e_machine") == 62
                  and p0.get("elf", {}).get("e_type") == 1,
                  json.dumps(p0.get("elf", {}))[:200])
        rep.check("big: symbol GLOBAL FUNC in ordinary .text section",
                  sym.get("bind") == "GLOBAL" and sym.get("type") == "FUNC"
                  and sym.get("section_number_kind") == "ordinary_section"
                  and sym.get("section_name") == ".text" and sym.get("st_shndx") == 1,
                  json.dumps(sym))
    qe = r_big.get("index", {}).get("query_entries", [])
    rep.check("big: index has one matching entry pointing at the same header",
              len(qe) == 1 and qe[0].get("target_kind") == "member_header"
              and qe[0].get("target_member_header_offset") == big_off,
              json.dumps(qe)[:300])
    cov = r_big.get("coverage", {})
    rep.check("big: all 3 ordinary members fully checked",
              cov.get("ordinary_member_count") == 3 and cov.get("members_fully_checked") == 3,
              json.dumps(cov)[:300])

    # --- 3. identical basename -> offset disambiguation ----------------------
    rep.section("3. same basename util.o in two records distinguished by offset")
    status, r_same = post_verify(args.base_url, {
        "archive": "verify_demo/bigdebug.a", "symbol": "vd_shared", "max_bytes": BIG_BUDGET})
    rep.check("same-name: HTTP 200 complete", status == 200 and r_same.get("scan_complete") is True,
              f"status={status}")
    sp = r_same.get("providers", [])
    got_offsets = sorted(p.get("header_offset") for p in sp)
    rep.check("same-name: two providers at the two util.o header offsets",
              len(sp) == 2 and got_offsets == sorted(util_offsets),
              f"got={got_offsets} want={sorted(util_offsets)}")
    rep.check("same-name: both records carry the identical name util.o",
              all(p.get("name") == "util.o" and p.get("basename") == "util.o" for p in sp),
              json.dumps([(p.get("name"), p.get("header_offset")) for p in sp]))
    groups = {g.get("basename"): g for g in r_same.get("basename_groups", [])}
    rep.check("same-name: basename_groups lists util.o x2 with offsets",
              "util.o" in groups and groups["util.o"].get("record_count") == 2
              and sorted(r["header_offset"] for r in groups["util.o"]["records"]) == sorted(util_offsets),
              json.dumps(groups.get("util.o"))[:300])
    ipm = {m.get("header_offset"): m for m in r_same.get("index_pointed_members", [])}
    rep.check("same-name: index list has both offsets and both report provides_symbol",
              all(o in ipm and ipm[o].get("provides_symbol") is True for o in util_offsets),
              json.dumps(r_same.get("index_pointed_members"))[:400])
    rep.check("same-name: verdict consistent with offset set",
              r_same.get("conclusion", {}).get("verdict") == "index_consistent"
              and r_same.get("conclusion", {}).get("index_header_offsets") == sorted(util_offsets),
              json.dumps(r_same.get("conclusion"))[:300])

    for sym_name, want_off in (("vd_d1_only", util_offsets[0]), ("vd_d2_only", util_offsets[1])):
        status, r_one = post_verify(args.base_url, {
            "archive": "verify_demo/bigdebug.a", "symbol": sym_name, "max_bytes": BIG_BUDGET})
        offs = [p.get("header_offset") for p in r_one.get("providers", [])]
        rep.check(f"same-name: {sym_name} resolves only to offset {want_off}",
                  status == 200 and offs == [want_off], f"offsets={offs}")

    # --- 4. GET variant ------------------------------------------------------
    rep.section("4. GET /api/v1/verify-symbol example path")
    status, r_get = get_verify(args.base_url, "verify_demo/bigdebug.a",
                               "vd_big_symbol", BIG_BUDGET)
    rep.check("GET: HTTP 200 and same provider offset",
              status == 200 and (r_get.get("providers") or [{}])[0].get("header_offset") == big_off,
              f"status={status}")
    rep.check("GET: deterministic byte accounting matches POST",
              r_get.get("bytes_read") == r_big.get("bytes_read"),
              f"get={r_get.get('bytes_read')} post={r_big.get('bytes_read')}")

    # --- 5. index corruption -------------------------------------------------
    rep.section("5. corrupted GNU index -> exact error offset, real providers kept")
    ib = fx["index_bad"]
    status, r_bad = post_verify(args.base_url, {
        "archive": "verify_demo/index_bad.a", "symbol": "idx_target_sym",
        "max_bytes": GENEROUS_CAP})
    rep.check("index-bad: HTTP 200 diagnostic report", status == 200, f"status={status}")
    rep.check("index-bad: archive walk still complete", r_bad.get("scan_complete") is True,
              f"issues={issue_codes(r_bad)}")
    iss = find_issue(r_bad, "index_target_not_member_header")
    rep.check("index-bad: index_target_not_member_header reported", iss is not None,
              str(issue_codes(r_bad)))
    if iss:
        loc = iss.get("location", {})
        rep.check("index-bad: error offset == crafted target byte",
                  loc.get("offset") == ib["bad_target_offset"],
                  f"loc.offset={loc.get('offset')} want={ib['bad_target_offset']}")
        rep.check("index-bad: offset-word location recorded",
                  loc.get("index_offset_word_archive_offset") == ib["offset_word_archive_offset"],
                  f"loc={loc}")
        rep.check("index-bad: failure reason recorded",
                  bool(loc.get("failure_reason")), json.dumps(loc)[:300])
    rep.check("index-bad: verdict index_corrupt -> rebuild_index",
              r_bad.get("conclusion", {}).get("verdict") == "index_corrupt"
              and r_bad.get("conclusion", {}).get("ci_action") == "rebuild_index",
              json.dumps(r_bad.get("conclusion"))[:300])
    rep.check("index-bad: actual ELF provider at the original member offset preserved",
              r_bad.get("conclusion", {}).get("provider_header_offsets") == [ib["old_target_offset"]],
              json.dumps(r_bad.get("conclusion", {}).get("provider_header_offsets")))
    rep.check("index-bad: symbol presence still 'present' from ELF truth",
              r_bad.get("conclusion", {}).get("symbol_presence") == "present")
    rep.check("index-bad: difference entry present",
              any(d.get("kind") == "index_target_not_member_header"
                  for d in r_bad.get("differences", [])),
              json.dumps(r_bad.get("differences"))[:300])
    rep.check("index-bad: probe re-read bytes are counted (repeated_read_bytes>0)",
              r_bad.get("repeated_read_bytes", 0) > 0,
              f"repeated={r_bad.get('repeated_read_bytes')} total={r_bad.get('bytes_read')}")

    idang = fx["index_dangling"]
    status, r_dang = post_verify(args.base_url, {
        "archive": "verify_demo/index_dangling.a", "symbol": "idx_target_sym",
        "max_bytes": GENEROUS_CAP})
    iss_d = find_issue(r_dang, "index_target_not_member_header")
    rep.check("index-dangling: issue offset == target past EOF",
              iss_d is not None and iss_d.get("location", {}).get("offset") == idang["bad_target_offset"]
              and iss_d["location"].get("failure_reason", "").startswith("offset beyond archive end"),
              json.dumps(iss_d)[:300] if iss_d else "no issue")
    rep.check("index-dangling: rebuild_index verdict",
              r_dang.get("conclusion", {}).get("ci_action") == "rebuild_index")

    # --- 6. truncation -------------------------------------------------------
    rep.section("6. truncated archive -> error at cut, unknown presence, unexamined range")
    tr = fx["truncated"]
    status, r_tr = post_verify(args.base_url, {
        "archive": "verify_demo/truncated.a", "symbol": "trunc_lost_sym",
        "max_bytes": GENEROUS_CAP})
    rep.check("truncated: HTTP 200 report", status == 200, f"status={status} body={str(r_tr)[:200]}")
    rep.check("truncated: scan_complete=false / stop corruption",
              r_tr.get("scan_complete") is False and r_tr.get("stop_reason") == "corruption",
              f"complete={r_tr.get('scan_complete')} stop={r_tr.get('stop_reason')}")
    iss_t = find_issue(r_tr, "archive_member_data_truncated")
    rep.check("truncated: archive_member_data_truncated at cut offset",
              iss_t is not None and iss_t.get("location", {}).get("offset") == tr["cut_offset"],
              f"issue={json.dumps(iss_t)[:300] if iss_t else None} want cut={tr['cut_offset']}")
    rep.check("truncated: presence unknown (never claim absent)",
              r_tr.get("conclusion", {}).get("symbol_presence") == "unknown"
              and r_tr.get("conclusion", {}).get("ci_action") == "rerun_with_larger_budget_or_repair",
              json.dumps(r_tr.get("conclusion"))[:300])
    unexamined = r_tr.get("coverage", {}).get("unexamined_members", [])
    rep.check("truncated: cut member listed as unexamined at its header offset",
              any(m.get("header_offset") == tr["lost_member_header_offset"]
                  and m.get("check_status") == "truncated_record" for m in unexamined),
              json.dumps(unexamined)[:400])
    qe_t = r_tr.get("index", {}).get("query_entries", [])
    rep.check("truncated: index entry for lost symbol still points at the intact header",
              len(qe_t) == 1 and qe_t[0].get("target_offset") == tr["lost_member_header_offset"]
              and qe_t[0].get("target_kind") == "member_header",
              json.dumps(qe_t)[:300])

    status, r_tr_ok = post_verify(args.base_url, {
        "archive": "verify_demo/truncated.a", "symbol": "trunc_ok_sym",
        "max_bytes": GENEROUS_CAP})
    ok_offsets = [p.get("header_offset") for p in r_tr_ok.get("providers", [])]
    rep.check("truncated: verified earlier provider preserved despite later cut",
              r_tr_ok.get("scan_complete") is False and ok_offsets == [tr["ok_member_header_offset"]],
              f"offsets={ok_offsets}")

    # --- 7. symbol table crossing member boundary ----------------------------
    rep.section("7. ELF symbol table crossing the member boundary")
    sc = fx["symtab_cross"]
    status, r_sc = post_verify(args.base_url, {
        "archive": "verify_demo/symtab_cross.a", "symbol": "cross_sym",
        "max_bytes": GENEROUS_CAP})
    rep.check("symtab-cross: HTTP 200 report", status == 200, f"status={status}")
    rep.check("symtab-cross: scan_complete=false", r_sc.get("scan_complete") is False)
    iss_c = find_issue(r_sc, "elf_symtab_crosses_member_boundary")
    rep.check("symtab-cross: precise boundary offset reported",
              iss_c is not None and iss_c.get("location", {}).get("offset") == sc["boundary_offset"]
              and iss_c["location"].get("section_index") == sc["symtab_section_index"],
              json.dumps(iss_c)[:400] if iss_c else "missing")
    rep.check("symtab-cross: verdict inconclusive",
              r_sc.get("conclusion", {}).get("verdict") == "inconclusive")

    # --- 8. budget exhaustion ------------------------------------------------
    rep.section("8. tiny read budget stops the scan and reports unexamined ranges")
    status, r_budget = post_verify(args.base_url, {
        "archive": "verify_demo/bigdebug.a", "symbol": "vd_big_symbol",
        "max_bytes": BUDGET_DEMO_CAP})
    rep.check("budget: HTTP 200 report", status == 200, f"status={status}")
    rep.check("budget: budget_exhausted=true", r_budget.get("budget_exhausted") is True)
    rep.check("budget: bytes_read never exceeds cap",
              isinstance(r_budget.get("bytes_read"), int) and r_budget["bytes_read"] <= BUDGET_DEMO_CAP,
              f"bytes_read={r_budget.get('bytes_read')} cap={BUDGET_DEMO_CAP}")
    rep.check("budget: scan_complete=false and presence unknown",
              r_budget.get("scan_complete") is False
              and r_budget.get("conclusion", {}).get("symbol_presence") == "unknown")
    iss_b = find_issue(r_budget, "read_budget_exhausted")
    rep.check("budget: read_budget_exhausted issue with position/remaining",
              iss_b is not None and isinstance(iss_b.get("location", {}).get("offset"), int)
              and iss_b["location"].get("wanted_length") and "remaining_bytes" in iss_b["location"],
              json.dumps(iss_b)[:300] if iss_b else "missing")
    rep.check("budget: unexamined members/ranges listed",
              len(r_budget.get("coverage", {}).get("unexamined_members", [])) >= 1
              and bool(r_budget.get("coverage", {}).get("unexamined_ranges")),
              json.dumps(r_budget.get("coverage", {}).get("unexamined_members"))[:300])
    rep.measurements["budget_stop"] = {
        "cap": BUDGET_DEMO_CAP, "bytes_read": r_budget.get("bytes_read"),
        "stop_offset": (iss_b or {}).get("location", {}).get("offset")}

    # --- 9. request-level errors ---------------------------------------------
    rep.section("9. thin input / bad parameters / path escape use the 4xx envelope")
    status, r_thin = post_verify(args.base_url, {
        "archive": "verify_demo/thin_demo.a", "symbol": "vd_shared", "max_bytes": GENEROUS_CAP})
    rep.check("thin archive -> 422 archive_format_error",
              status == 422 and r_thin.get("error", {}).get("code") == "archive_format_error"
              and r_thin.get("error", {}).get("location", {}).get("kind") == "thin",
              f"status={status} body={str(r_thin)[:250]}")

    status, r_zero = post_verify(args.base_url, {
        "archive": "verify_demo/bigdebug.a", "symbol": "vd_big_symbol", "max_bytes": 0})
    rep.check("max_bytes=0 -> 422", status == 422, f"status={status} body={str(r_zero)[:200]}")

    status, r_esc = post_verify(args.base_url, {
        "archive": "../../../../etc/passwd", "symbol": "x", "max_bytes": 1000})
    rep.check("path traversal -> 422 path_outside_build_root",
              status == 422 and r_esc.get("error", {}).get("code") == "path_outside_build_root",
              f"status={status} body={str(r_esc)[:250]}")

    status, r_missing = post_verify(args.base_url, {
        "archive": "verify_demo/does_not_exist.a", "symbol": "x", "max_bytes": 1000})
    rep.check("missing archive -> 4xx structured error",
              400 <= status < 500 and "error" in r_missing, f"status={status} body={str(r_missing)[:200]}")

    # --- 10. recovery --------------------------------------------------------
    rep.section("10. service still serves a complete verification after error batch")
    status, r_rec = post_verify(args.base_url, {
        "archive": "verify_demo/bigdebug.a", "symbol": "vd_big_symbol", "max_bytes": BIG_BUDGET})
    rep.check("recovery: bigdebug verification 200 complete again",
              status == 200 and r_rec.get("scan_complete") is True
              and r_rec.get("conclusion", {}).get("verdict") == "index_consistent",
              f"status={status}")

    write_report(rep, args.report)
    print("\n" + "=" * 72)
    m = rep.measurements.get("bigdebug", {})
    if m:
        print("HEADLINE: 4.2 MB debug-heavy library fully verified with")
        print(f"  archive_size={m.get('archive_size_bytes')} B, budget={m.get('budget_bytes')} B, "
              f"bytes_read={m.get('bytes_read')} B "
              f"(unique {m.get('unique_bytes_read')}, calls {m.get('read_call_count')})")
        if m.get("bytes_read"):
            print(f"  read fraction of library = {m['bytes_read'] / m['archive_size_bytes']:.3%}; "
                  f"budget/library = {m['budget_bytes'] / m['archive_size_bytes']:.3%}")
    if rep.failures:
        print(f"VERIFY DEMO RESULT: {len(rep.checks) - len(rep.failures)}/{len(rep.checks)} CHECKS PASSED; "
              f"{len(rep.failures)} FAILURE(S)")
        for f in rep.failures:
            print("  -", f)
        return 1
    print(f"VERIFY DEMO RESULT: ALL {len(rep.checks)} CHECKS PASSED")
    return 0


def write_report(rep: Report, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(
        {"total": len(rep.checks), "passed": sum(1 for c in rep.checks if c["ok"]),
         "failures": rep.failures, "measurements": rep.measurements, "checks": rep.checks},
        ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[report] {out}")


if __name__ == "__main__":
    raise SystemExit(main())
