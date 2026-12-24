#!/usr/bin/env bash
set -euo pipefail
BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "=== 1. Checking MANIFEST.sha256 ==="
(cd "$BUNDLE_DIR" && sha256sum -c MANIFEST.sha256)
echo "=== 2. Running idemcore-fr-verify (strict JSON, Ed25519, Merkle proofs, anchors) ==="
PYTHON_BIN="${IDEMCORE_FR_PYTHON:-python3}"
"$PYTHON_BIN" -m idemcore_flight_recorder.verifier "$BUNDLE_DIR" --json
