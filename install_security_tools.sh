#!/usr/bin/env bash
# install_security_tools.sh
#
# Installs the free / open-source tools the Laptop Security Audit project depends on.
# Safe to re-run — every step is idempotent.
#
# Run with:    bash ~/SecurityAudit/install_security_tools.sh
#
# What it installs:
#   Homebrew CLI:
#     - clamav         (signature-based malware scanner)
#     - osv-scanner    (CVE scanner for project manifests)
#     - lynis          (system hardening audit)
#     - mas            (Mac App Store CLI, for inventory)
#     - jq             (used by inventory/diff scripts)
#   Objective-See GUI apps (via Homebrew Cask, free, by Patrick Wardle):
#     - knockknock     (persistence enumeration)
#     - taskexplorer   (process inspector + VirusTotal)
#     - netiquette     (point-in-time network connections)
#   Plus:
#     - freshclam      (pulls latest ClamAV signatures)

set -u

AUDIT_DIR="${AUDIT_DIR:-$HOME/SecurityAudit}"
LOG_FILE="$AUDIT_DIR/install.log"
mkdir -p "$AUDIT_DIR"

ts() { date '+%Y-%m-%d %H:%M:%S'; }
log() { echo "[$(ts)] $*" | tee -a "$LOG_FILE"; }

log "=== install_security_tools.sh starting ==="
log "Audit dir: $AUDIT_DIR"
log "macOS:     $(sw_vers -productVersion 2>/dev/null) ($(uname -m))"

# ---- 1. Homebrew ----------------------------------------------------------
if ! command -v brew >/dev/null 2>&1; then
  log "Homebrew not found."
  echo
  echo "Homebrew isn't installed. Install it first by running:"
  echo '  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"'
  echo "Then re-run this script."
  exit 1
fi
log "Homebrew: $(brew --version | head -n 1)"

# Make brew formula install non-interactive
export HOMEBREW_NO_AUTO_UPDATE=1
export HOMEBREW_NO_ANALYTICS=1

# ---- 2. CLI formulas ------------------------------------------------------
FORMULAS=(clamav osv-scanner lynis mas jq)
log "Installing CLI formulas: ${FORMULAS[*]}"
for f in "${FORMULAS[@]}"; do
  if brew list --formula --versions "$f" >/dev/null 2>&1; then
    log "  [skip] $f already installed ($(brew list --formula --versions "$f"))"
  else
    log "  [install] $f"
    if brew install "$f" >>"$LOG_FILE" 2>&1; then
      log "  [ok]   $f"
    else
      log "  [FAIL] $f — see $LOG_FILE"
    fi
  fi
done

# ---- 3. Objective-See casks ----------------------------------------------
CASKS=(knockknock taskexplorer netiquette)
log "Installing Objective-See casks: ${CASKS[*]}"
for c in "${CASKS[@]}"; do
  if brew list --cask --versions "$c" >/dev/null 2>&1; then
    log "  [skip] $c already installed"
  else
    log "  [install] $c"
    if brew install --cask "$c" >>"$LOG_FILE" 2>&1; then
      log "  [ok]   $c"
    else
      log "  [FAIL] $c — see $LOG_FILE (likely needs Terminal -> Full Disk Access on first run)"
    fi
  fi
done

# ---- 4. ClamAV configuration + signatures --------------------------------
CLAMAV_PREFIX="$(brew --prefix clamav 2>/dev/null || true)"
if [ -n "$CLAMAV_PREFIX" ] && [ -d "$CLAMAV_PREFIX/etc" ]; then
  log "Configuring ClamAV at $CLAMAV_PREFIX/etc"
  for sample in freshclam.conf.sample clamd.conf.sample; do
    src="$CLAMAV_PREFIX/etc/$sample"
    dst="$CLAMAV_PREFIX/etc/${sample%.sample}"
    if [ -f "$src" ] && [ ! -f "$dst" ]; then
      cp "$src" "$dst"
      # Comment out the "Example" line that ships disabled-by-default
      sed -i '' 's/^Example/#Example/' "$dst" || true
      log "  [ok] wrote $dst"
    fi
  done

  if command -v freshclam >/dev/null 2>&1; then
    log "Running freshclam to pull latest signatures (may take a minute)..."
    if freshclam >>"$LOG_FILE" 2>&1; then
      log "  [ok] signatures up to date"
    else
      log "  [WARN] freshclam returned non-zero — see $LOG_FILE"
    fi
  fi
fi

# ---- 5. Summary -----------------------------------------------------------
log "=== summary ==="
{
  echo "Installed CLI tools:"
  for f in "${FORMULAS[@]}"; do
    v="$(brew list --formula --versions "$f" 2>/dev/null | head -n 1)"
    printf "  %-15s %s\n" "$f" "${v:-MISSING}"
  done
  echo "Installed casks:"
  for c in "${CASKS[@]}"; do
    if brew list --cask --versions "$c" >/dev/null 2>&1; then
      printf "  %-15s ok\n" "$c"
    else
      printf "  %-15s MISSING\n" "$c"
    fi
  done
  echo
  echo "ClamAV signatures dir:"
  if [ -n "$CLAMAV_PREFIX" ]; then
    ls -lh "$CLAMAV_PREFIX/share/clamav" 2>/dev/null | head -n 10 || echo "  (not yet populated)"
  fi
} | tee -a "$LOG_FILE"

log "=== done. log: $LOG_FILE ==="
echo
echo "Next: come back to Cowork and say 'installs done' (or paste any errors)."
