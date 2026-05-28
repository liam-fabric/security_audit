#!/usr/bin/env bash
# deploy.sh — copy persistence.sh into the user's audit folder and verify.
set -euo pipefail

AUDIT_DIR="${1:-}"
[ -z "$AUDIT_DIR" ] && { echo "Usage: bash deploy.sh <audit-dir>" >&2; exit 2; }
[ ! -d "$AUDIT_DIR" ] && { echo "ERROR: audit dir not found: $AUDIT_DIR" >&2; exit 3; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$SCRIPT_DIR/persistence.sh"
DST="$AUDIT_DIR/persistence.sh"

[ ! -f "$SRC" ] && { echo "ERROR: source missing: $SRC" >&2; exit 4; }

cp "$SRC" "$DST"
chmod +x "$DST"

[ ! -x "$DST" ] && { echo "ERROR: deploy verification failed: $DST" >&2; exit 5; }
SRC_SIZE=$(wc -c <"$SRC" | tr -d ' ')
DST_SIZE=$(wc -c <"$DST" | tr -d ' ')
[ "$SRC_SIZE" != "$DST_SIZE" ] && { echo "ERROR: size mismatch (src=$SRC_SIZE dst=$DST_SIZE)" >&2; exit 6; }

echo "DEPLOYED: $DST ($DST_SIZE bytes, executable)"
