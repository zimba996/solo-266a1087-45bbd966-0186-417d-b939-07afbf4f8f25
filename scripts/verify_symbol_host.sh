#!/usr/bin/env bash
# Run the read-only symbol-verification demo + assertion suite on the host
# against a uvicorn server started from the working tree. Requires Python with
# fastapi/uvicorn (see requirements.txt) and the GNU toolchain (gcc/ar/objcopy).
# This is the host equivalent of the Docker Compose `symbol-demo` service.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PORT="${VERIFY_PORT:-8000}"
export BUILD_ROOT="$REPO_ROOT/samples/build"
export PYTHONPATH="$REPO_ROOT/service${PYTHONPATH:+:$PYTHONPATH}"
WORK="$REPO_ROOT/samples/work"
mkdir -p "$WORK"

echo "==> starting uvicorn on 127.0.0.1:${PORT} (BUILD_ROOT=${BUILD_ROOT})"
python3 -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" \
    >"$WORK/verify_symbol_uvicorn.log" 2>&1 &
SERVER_PID=$!

cleanup() {
    if kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

for _ in $(seq 1 90); do
    if python3 - <<PY 2>/dev/null
import urllib.request
urllib.request.urlopen("http://127.0.0.1:${PORT}/healthz", timeout=2)
PY
    then
        echo "==> service is healthy"
        break
    fi
    sleep 1
done

python3 "$REPO_ROOT/samples/verify_symbol_demo.py" \
    --base-url "http://127.0.0.1:${PORT}" "$@"
