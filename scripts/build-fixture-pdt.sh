#!/usr/bin/env bash
#
# build-fixture-pdt.sh — build + boot-assert the SHARED GATE-FIXTURE pdt binary.
#
# Fix (b) of issue 0dd10f49 (the Oct-31 class, recurred Nov 8): the shared
# fixture binary gets rebuilt WITHOUT --features sqlite-backend by unrelated
# work in this tree — the default build silently falls back to the Mongodb
# arm, the fixture crashes on boot ("backend: Mongodb" + connection-string
# error), and every fame IT-gate fixture test goes deterministic red.
# This script is the ONLY sanctioned way to (re)build the fixture binary:
# it builds with the feature flags the harness contract depends on and
# REFUSES to report success until the built binary has booted healthy on
# sqlite. An unscripted rebuild can no longer drop the flag silently.
#
# HOSTING BOX (the live fixture): nox — /Projects/Podtan/pdt on the nox seat
#   is the shared fixture the fame IT gate consumes via the sibling layout
#   (../pdt/target/debug/pdt) or FAME_IT_PDT_BIN. Evidence (2026-11-29,
#   paydar sweep): elan's clone is stale (6dea1bd, binaries mtime Jul 26),
#   azur has no pdt clone; the Nov-8 in-session repair (Hafez) ran at this
#   exact path. Deploy-vs-gate are SEPARATE artifacts: the deploy builds
#   --release --features sqlite-backend on azur from the tag; the gate
#   fixture is a DEBUG build on the builder box. (Artifact-inventory
#   question: ravand's lane.)
#
# Usage: ./scripts/build-fixture-pdt.sh
#
# Environment:
#   FIXTURE_PORT — scratch port for the boot assert (default: 18099)
#
# Exit contract: 0 = binary built AND boot-asserted on sqlite.
#                non-zero = loud failure naming the remedy. Nothing silent.
#
set -euo pipefail

cd "$(dirname "$0")/.."

PORT="${FIXTURE_PORT:-18099}"
HOST="127.0.0.1"
BIN="target/debug/pdt"
SCRATCH="$(mktemp -d /tmp/pdt-fixture-assert.XXXXXX)"
BOOT_LOG="${SCRATCH}/boot.log"
HEALTH_URL="http://${HOST}:${PORT}/health"

fail() {
    echo "FAIL: $*" >&2
    echo "Remedy: cargo build --features sqlite-backend --bin pdt" \
        "(or re-run this script) — NEVER a bare 'cargo build' for the fixture." >&2
    exit 1
}

cleanup() {
    if [ -n "${PID:-}" ] && kill -0 "$PID" 2>/dev/null; then
        kill "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
    rm -rf "${SCRATCH}"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 1. Build the fixture binary WITH the harness-contract feature flags.
#    Debug build (the fixture contract); the release deploy build is a
#    different artifact and does not pass through here.
# ---------------------------------------------------------------------------
echo "==> building fixture: cargo build --features sqlite-backend --bin pdt"
BUILD_LOG="${SCRATCH}/build.log"
if ! cargo build --features sqlite-backend --bin pdt >"${BUILD_LOG}" 2>&1; then
    cat "${BUILD_LOG}" >&2
    fail "cargo build --features sqlite-backend failed"
fi
echo "    build ok"

# ---------------------------------------------------------------------------
# 2. Boot assert: the built binary MUST come up healthy on sqlite.
#    Env form = the local IT-gate contract (procedure d4ff6605). The boot
#    log line "Configuration loaded (backend: Sqlite)" is the authoritative
#    feature-presence proof — /health does not carry a backend field.
# ---------------------------------------------------------------------------
mkdir -p "${SCRATCH}/instances"
env PDT_HOST="${HOST}" \
    PDT_PORT="${PORT}" \
    PDT_DB_BACKEND=sqlite \
    SQLITE_PATH="${SCRATCH}/root.db" \
    PDT_INSTANCES_DIR="${SCRATCH}/instances" \
    AUTH_ENABLED=false \
    AUTH_DEV_MODE=true \
    ./${BIN} >"${BOOT_LOG}" 2>&1 &
PID=$!

# Poll to health (never a fixed sleep — startup races make sleeps lie).
HEALTHY=""
for _ in $(seq 1 80); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "${BOOT_LOG}" >&2
        fail "fixture binary exited during boot assert"
    fi
    BODY="$(curl -s -m 2 "${HEALTH_URL}" || true)"
    case "${BODY}" in
        *'"status":"healthy"'*|*'"status": "healthy"'*) HEALTHY=1; break ;;
    esac
    sleep 0.25
done
[ -n "${HEALTHY}" ] || { cat "${BOOT_LOG}" >&2; fail "fixture never answered /health healthy on ${HEALTH_URL}"; }
echo "    /health healthy: ${BODY}"

# The feature assert: the boot log must name the Sqlite backend.
if ! grep -q "backend: Sqlite" "${BOOT_LOG}"; then
    cat "${BOOT_LOG}" >&2
    fail "boot log does not name 'backend: Sqlite' — the sqlite-backend feature is NOT compiled in (silent Mongodb fallback class, 0dd10f49)"
fi
if grep -q "backend: Mongodb" "${BOOT_LOG}"; then
    cat "${BOOT_LOG}" >&2
    fail "boot log names 'backend: Mongodb' — the sqlite-backend feature is NOT compiled in (0dd10f49 class)"
fi

echo "==> FIXTURE GREEN: ${BIN} built with sqlite-backend and boot-asserted healthy"
echo "    (backend: Sqlite confirmed from the boot log; scratch ${SCRATCH} removed on exit)"
