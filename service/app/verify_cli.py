"""Command-line front end to the read-only symbol verifier.

Example:

    PYTHONPATH=service python3 -m app.verify_cli \
        --build-root samples/build \
        --archive verify_demo/bigdebug.a \
        --symbol vd_big_symbol \
        --max-bytes 131072 \
        [--out samples/work/verify_big.json]

Exit codes: 0 when the report was produced (including incomplete/corrupt
reports -- the report itself carries ``scan_complete``/``conclusion``);
2 for request-level errors (path escape, missing file, bad magic, ...).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .errors import PackagingError
from .verify import verify_symbol


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Verify a symbol in a normal GNU .a: compare the / index "
                    "against actual ELF providers with a counted read budget")
    ap.add_argument("--build-root",
                    default=os.environ.get("BUILD_ROOT", "/build"))
    ap.add_argument("--archive", required=True,
                    help="normal GNU .a path relative to --build-root (or inside it)")
    ap.add_argument("--symbol", required=True, help="exact symbol name")
    ap.add_argument("--max-bytes", type=int, required=True,
                    help="maximum total archive bytes to read (repeats count)")
    ap.add_argument("--out", help="optional path to write the JSON report")
    args = ap.parse_args(argv)

    try:
        report = verify_symbol(args.build_root, args.archive, args.symbol, args.max_bytes)
    except PackagingError as exc:
        print(json.dumps(exc.to_dict(), ensure_ascii=False, indent=2), file=sys.stderr)
        return 2

    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote report {out}")

    c = report["conclusion"]
    print(
        f"symbol={report['symbol']!r} archive={Path(report['archive']['path']).name} "
        f"scan_complete={report['scan_complete']} "
        f"bytes_read={report['bytes_read']}/{report['bytes_read_limit']} "
        f"(unique {report['unique_bytes_read']}, repeated {report['repeated_read_bytes']})"
    )
    print(f"  verdict={c['verdict']} action={c['ci_action']} presence={c['symbol_presence']}")
    print(f"  index offsets   : {c['index_header_offsets']}")
    print(f"  provider offsets: {c['provider_header_offsets']}")
    for issue in report["issues"]:
        loc = issue.get("location", {})
        print(f"  [{issue['severity']}] {issue['code']} @offset={loc.get('offset')}: "
              f"{issue['message']}")
    if not args.out:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
