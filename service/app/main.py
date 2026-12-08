"""FW thin-archive packager service (FastAPI).

Run locally:

    BUILD_ROOT=/path/to/build PYTHONPATH=service \
        python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000

In Docker Compose the build root is mounted at ``/samples/build``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from . import packager, verify
from .errors import PackagingError


def _default_build_root() -> str:
    return os.environ.get("BUILD_ROOT", "/build")


BUILD_ROOT = Path(_default_build_root())

app = FastAPI(
    title="FW Thin Archive Packager",
    version="1.0.0",
    description=(
        "Package the members actually pulled by a link from a GNU ar thin "
        "archive into a self-contained normal .a, preserving original order."
    ),
)


class PackageRequest(BaseModel):
    entry: str = Field(
        ...,
        min_length=1,
        max_length=4096,
        description="Entry .o path, relative to BUILD_ROOT or absolute inside it.",
        examples=["main.o"],
    )
    thin_archive: str = Field(
        ...,
        min_length=1,
        max_length=4096,
        description="GNU ar thin archive path, relative to BUILD_ROOT or absolute inside it.",
        examples=["lib/libfw_thin.a"],
    )
    output_name: str = Field(
        default="packed.a",
        max_length=255,
        description="Suggested download filename (sanitized).",
    )


class VerifySymbolRequest(BaseModel):
    archive: str = Field(
        ...,
        min_length=1,
        max_length=4096,
        description="Normal (fat) GNU .a path, relative to BUILD_ROOT or absolute inside it.",
        examples=["verify_demo/bigdebug.a"],
    )
    symbol: str = Field(
        ...,
        min_length=1,
        max_length=256,
        description="Exact symbol name to verify (e.g. a C function name, no mangling).",
        examples=["vd_big_symbol"],
    )
    max_bytes: int = Field(
        ...,
        ge=1,
        le=10**12,
        description=(
            "Maximum number of archive bytes the verifier may read in total "
            "(repeated reads count too). Seek-skipped debug sections are not read."
        ),
        examples=[131072],
    )


def _toolchain_info() -> dict[str, Any]:
    info: dict[str, Any] = {"ar": shutil.which("ar"), "gcc": shutil.which("gcc"),
                            "nm": shutil.which("nm"), "readelf": shutil.which("readelf")}
    for tool in ("ar", "gcc"):
        path = info.get(tool)
        if path:
            try:
                proc = subprocess.run([path, "--version"], capture_output=True, text=True,
                                      timeout=5, check=False)
                info[f"{tool}_version"] = (proc.stdout or proc.stderr).splitlines()[0] if (
                    proc.stdout or proc.stderr) else ""
            except (OSError, subprocess.SubprocessError):
                info[f"{tool}_version"] = None
    return info


@app.get("/healthz", tags=["meta"])
@app.get("/health", tags=["meta"])
def healthz() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "fw-thin-packager",
        "version": app.version,
        "build_root": str(BUILD_ROOT),
        "build_root_exists": BUILD_ROOT.is_dir(),
        "toolchain": _toolchain_info(),
    }


@app.get("/", tags=["meta"])
def root() -> dict[str, Any]:
    return {
        "service": "fw-thin-packager",
        "endpoints": {
            "health": "GET /healthz",
            "package": "POST /api/v1/package -> application/x-gnu-ar (normal .a)",
            "analyze": "POST /api/v1/analyze -> selection manifest JSON",
            "verify_symbol": (
                "POST/GET /api/v1/verify-symbol -> index-vs-ELF symbol verification "
                "with byte budget and error offsets"
            ),
            "docs": "/docs",
        },
        "build_root": str(BUILD_ROOT),
    }


@app.post("/api/v1/analyze", tags=["package"])
@app.post("/analyze", tags=["package"])
def analyze(req: PackageRequest) -> dict[str, Any]:
    """Run the full analysis and return the selection manifest (no archive)."""
    result = packager.analyze(BUILD_ROOT, req.entry, req.thin_archive)
    return result.manifest


@app.post("/api/v1/package", tags=["package"])
@app.post("/package", tags=["package"])
def package(req: PackageRequest) -> Response:
    """Return a normal GNU ``.a`` containing only the link-used members.

    Success: ``200`` with ``application/x-gnu-ar`` bytes and an
    ``X-Pack-Manifest-B64`` header carrying the full JSON manifest.

    Failure: ``4xx`` JSON ``{"error": {code, message, location, details}}``;
    no archive body is produced and the service keeps serving later requests.
    """
    result = packager.analyze(BUILD_ROOT, req.entry, req.thin_archive)

    filename = os.path.basename(req.output_name or "packed.a")
    if not filename.endswith(".a"):
        filename += ".a"
    # Strip anything that could break the Content-Disposition header.
    filename = "".join(c for c in filename if c.isprintable() and c not in '"\r\n') or "packed.a"

    manifest_b64 = packager.manifest_header_value(result.manifest)
    return Response(
        content=result.archive_bytes,
        media_type="application/x-gnu-ar",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Pack-Member-Count": str(result.manifest["output"]["member_count"]),
            "X-Pack-Archive-Sha256": result.manifest["output"]["sha256"],
            "X-Pack-Manifest-B64": manifest_b64,
            "Cache-Control": "no-store",
        },
    )


@app.exception_handler(PackagingError)
async def packaging_error_handler(_request: Any, exc: PackagingError) -> JSONResponse:
    return JSONResponse(status_code=exc.http_status, content=exc.to_dict())


# ---------------------------------------------------------------------------
# Read-only symbol verification (index vs actual ELF providers, byte budget)
# ---------------------------------------------------------------------------


@app.post("/api/v1/verify-symbol", tags=["verify"])
@app.post("/verify-symbol", tags=["verify"])
def verify_symbol_post(req: VerifySymbolRequest) -> dict[str, Any]:
    """Verify one symbol in a normal GNU ``.a`` under ``BUILD_ROOT``.

    The response is a diagnostic report (HTTP 200) even when the archive is
    corrupt or the read budget is exhausted: it carries the index entries for
    the symbol, the members whose ELF tables actually provide it, byte-precise
    error locations, total bytes read and the ranges/members not examined.

    Request-level problems (path outside ``BUILD_ROOT``, missing archive, bad
    magic, thin archive, invalid parameters) use the standard 4xx error envelope.
    """
    return verify.verify_symbol(BUILD_ROOT, req.archive, req.symbol, req.max_bytes)


@app.get("/api/v1/verify-symbol", tags=["verify"])
@app.get("/verify-symbol", tags=["verify"])
def verify_symbol_get(archive: str, symbol: str, max_bytes: int) -> dict[str, Any]:
    """GET variant of :func:`verify_symbol_post` for curl/browser examples."""
    return verify.verify_symbol(BUILD_ROOT, archive, symbol, max_bytes)
