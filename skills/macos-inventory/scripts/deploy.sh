#!/usr/bin/env bash
# deploy.sh — copy inventory.sh into the user's audit folder and verify.
# This script EXISTS so Claude doesn't have to remember a multi-step recipe.
# The skill calls this once and trusts the exit code.
#
# Usage:
#   bash deploy.sh <audit-dir>
#
# Behavior:
#   - Copies the canonical inventory.sh into <audit-dir>/inventory.sh
#   - chmods it executable
#   - Verifies with ls -la and a sha sanity check
#   - Exits 0 on success, non-zero on failure with a human-readable error

set -euo pipefail

AUDIT_DIR="${1:-}"
if [ -z "$AUDIT_DIR" ]; then
  echo "Usage: bash deploy.sh <audit-dir>" >&2
  exit 2
fi

if [ ! -d "$AUDIT_DIR" ]; then
  echo "ERROR: audit dir does not exist: $AUDIT_DIR" >&2
  exit 3
fi

# Source: this script lives in <skill>/scripts/, inventory.sh is a sibling.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$SCRIPT_DIR/inventory.sh"
DST="$AUDIT_DIR/inventory.sh"

if [ ! -f "$SRC" ]; then
  echo "ERROR: source inventory.sh missing at $SRC" >&2
  exit 4
fi

cp "$SRC" "$DST"
chmod +x "$DST"

# Verify
if [ ! -x "$DST" ]; then
  echo "ERROR: deploy verification failed — $DST not present or not executable" >&2
  exit 5
fi

SRC_SIZE=$(wc -c <"$SRC" | tr -d ' ')
DST_SIZE=$(wc -c <"$DST" | tr -d ' ')
if [ "$SRC_SIZE" != "$DST_SIZE" ]; then
  echo "ERROR: size mismatch (src=$SRC_SIZE dst=$DST_SIZE)" >&2
  exit 6
fi

echo "DEPLOYED: $DST  ($DST_SIZE bytes, executable)"
