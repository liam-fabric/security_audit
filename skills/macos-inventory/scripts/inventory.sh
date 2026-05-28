#!/usr/bin/env bash
# inventory.sh — capture macOS software inventory as JSON
#
# Run by the macos-inventory Cowork skill.
#
# Usage:
#   bash inventory.sh [--baseline | --snapshot]
#
# Modes:
#   --baseline   write to ~/SecurityAudit/baseline/<ts>/  (default if no baseline exists yet)
#   --snapshot   write to ~/SecurityAudit/snapshots/<ts>/ (default if baseline exists)
#
# Idempotent. Exit-code 0 on partial success; the manifest.json records what worked.

set -u  # treat unset vars as errors, but don't -e — partial success is OK

AUDIT_DIR="${AUDIT_DIR:-$HOME/SecurityAudit}"
TS="$(date -u +%Y-%m-%dT%H-%M-%SZ)"

MODE="auto"
for arg in "$@"; do
  case "$arg" in
    --baseline) MODE="baseline" ;;
    --snapshot) MODE="snapshot" ;;
    -h|--help)
      sed -n '2,15p' "$0"; exit 0 ;;
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

# Auto-pick mode
if [ "$MODE" = "auto" ]; then
  if [ -z "$(ls -A "$AUDIT_DIR/baseline" 2>/dev/null)" ]; then
    MODE="baseline"
  else
    MODE="snapshot"
  fi
fi

OUT="$AUDIT_DIR/$MODE/$TS"
mkdir -p "$OUT"
LOG="$OUT/inventory.log"

log() { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG" >&2; }

log "=== macos-inventory starting ==="
log "mode:   $MODE"
log "output: $OUT"

# --- helper: capture command output into a JSON-or-error file ----------------
# Usage: capture <output-filename> <description> -- <cmd...>
capture() {
  local out_name="$1"; shift
  local desc="$1"; shift
  [ "$1" = "--" ] && shift
  local out_path="$OUT/$out_name"
  log "capturing: $desc"
  local tmp_err
  tmp_err="$(mktemp)"
  if "$@" >"$out_path" 2>"$tmp_err"; then
    log "  ok -> $out_name"
    rm -f "$tmp_err"
    SUCCESSES+=("$out_name")
    return 0
  else
    local code=$?
    log "  FAIL ($code): $desc"
    # Write the error AS a small JSON file so downstream parsers don't choke
    /usr/bin/python3 - "$out_path" "$desc" "$code" "$tmp_err" <<'PY'
import json, sys
out, desc, code, err_path = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
err_text = open(err_path, errors="replace").read().strip()[:4000]
with open(out, "w") as f:
    json.dump({"error": desc, "exit_code": code, "stderr": err_text}, f, indent=2)
PY
    rm -f "$tmp_err"
    FAILURES+=("$out_name")
    return 1
  fi
}

SUCCESSES=()
FAILURES=()

# --- 1. system info ----------------------------------------------------------
log "collecting system info"
/usr/bin/python3 - "$OUT/system.json" <<'PY' 2>>"$LOG" || true
import json, os, subprocess, sys, platform
out = sys.argv[1]
def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout.strip()
    except Exception as e:
        return f"<error: {e}>"
data = {
    "hostname": platform.node(),
    "uname": run(["uname", "-a"]),
    "sw_vers": {
        "product_name":    run(["sw_vers", "-productName"]),
        "product_version": run(["sw_vers", "-productVersion"]),
        "build_version":   run(["sw_vers", "-buildVersion"]),
    },
    "arch":   platform.machine(),
    "uptime": run(["uptime"]),
}
# hardware (parse the plist-ish output cheaply)
try:
    hw = subprocess.run(["system_profiler", "SPHardwareDataType", "-json"],
                        capture_output=True, text=True, timeout=20)
    if hw.returncode == 0:
        data["hardware"] = json.loads(hw.stdout)
except Exception as e:
    data["hardware_error"] = str(e)
with open(out, "w") as f:
    json.dump(data, f, indent=2)
PY
[ -s "$OUT/system.json" ] && { SUCCESSES+=("system.json"); log "  ok -> system.json"; } || FAILURES+=("system.json")

# --- 2. applications ---------------------------------------------------------
capture "applications.json" "system_profiler SPApplicationsDataType" -- \
  system_profiler SPApplicationsDataType -json -timeout 60

# --- 3. Homebrew formulas + casks --------------------------------------------
if command -v brew >/dev/null 2>&1; then
  # brew list --versions emits "name version1 version2..." per line — convert to JSON
  brew_to_json() {
    /usr/bin/python3 -c "
import json, sys
out = []
for line in sys.stdin:
    parts = line.strip().split()
    if parts:
        out.append({'name': parts[0], 'versions': parts[1:]})
print(json.dumps(out, indent=2))
"
  }
  log "capturing: brew formulas"
  if brew list --formula --versions 2>/dev/null | brew_to_json > "$OUT/brew_formulas.json"; then
    SUCCESSES+=("brew_formulas.json"); log "  ok -> brew_formulas.json"
  else
    echo '{"error":"brew list formulas failed"}' > "$OUT/brew_formulas.json"; FAILURES+=("brew_formulas.json")
  fi
  log "capturing: brew casks"
  if brew list --cask --versions 2>/dev/null | brew_to_json > "$OUT/brew_casks.json"; then
    SUCCESSES+=("brew_casks.json"); log "  ok -> brew_casks.json"
  else
    echo '{"error":"brew list casks failed"}' > "$OUT/brew_casks.json"; FAILURES+=("brew_casks.json")
  fi
  # Capture outdated packages — these are the most likely to have CVEs
  log "capturing: brew outdated"
  if brew outdated --json=v2 2>/dev/null > "$OUT/brew_outdated.json"; then
    OUTDATED_COUNT=$(/usr/bin/python3 -c "
import json, sys
d = json.load(open('$OUT/brew_outdated.json'))
print(len(d.get('formulae', [])) + len(d.get('casks', [])))
" 2>/dev/null || echo "?")
    SUCCESSES+=("brew_outdated.json"); log "  ok -> brew_outdated.json ($OUTDATED_COUNT outdated)"
  else
    echo '{"error":"brew outdated failed"}' > "$OUT/brew_outdated.json"; FAILURES+=("brew_outdated.json")
  fi
else
  log "  skip: brew not installed"
  echo '{"error":"brew not installed"}' > "$OUT/brew_formulas.json"
  echo '{"error":"brew not installed"}' > "$OUT/brew_casks.json"
  echo '{"error":"brew not installed"}' > "$OUT/brew_outdated.json"
fi

# --- 4. pip / pip3 -----------------------------------------------------------
PIP_PATHS=()
for p in pip3 pip; do
  if command -v "$p" >/dev/null 2>&1; then
    PIP_PATHS+=("$(command -v $p)")
  fi
done
# dedupe (pip and pip3 often point to the same binary)
UNIQ_PIPS=($(printf "%s\n" "${PIP_PATHS[@]:-}" | sort -u))
log "capturing: pip (${#UNIQ_PIPS[@]} distinct binaries)"
/usr/bin/python3 - "$OUT/pip.json" "${UNIQ_PIPS[@]:-}" <<'PY'
import json, subprocess, sys
out = sys.argv[1]
binaries = sys.argv[2:]
result = {}
for b in binaries:
    try:
        r = subprocess.run([b, "list", "--format=json"], capture_output=True, text=True, timeout=30)
        if r.returncode == 0:
            result[b] = json.loads(r.stdout)
        else:
            result[b] = {"error": r.stderr.strip()[:1000]}
    except Exception as e:
        result[b] = {"error": str(e)}
if not binaries:
    result = {"error": "no pip found"}
with open(out, "w") as f:
    json.dump(result, f, indent=2)
PY
SUCCESSES+=("pip.json"); log "  ok -> pip.json"

# --- 5. npm globals ----------------------------------------------------------
if command -v npm >/dev/null 2>&1; then
  capture "npm_global.json" "npm list -g --depth=0 --json" -- \
    npm list -g --depth=0 --json
else
  log "  skip: npm not installed"
  echo '{"error":"npm not installed"}' > "$OUT/npm_global.json"
fi

# --- 6. Mac App Store --------------------------------------------------------
if command -v mas >/dev/null 2>&1; then
  log "capturing: mas list"
  /usr/bin/python3 - "$OUT/mas.json" <<'PY'
import json, subprocess, sys, re
out = sys.argv[1]
try:
    r = subprocess.run(["mas", "list"], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        json.dump({"error": r.stderr.strip()[:1000]}, open(out, "w"), indent=2)
        sys.exit(0)
    apps = []
    # mas list format: "<id>  <Name>  (version)"
    pat = re.compile(r"^(\d+)\s+(.+?)\s+\(([^)]+)\)\s*$")
    for line in r.stdout.splitlines():
        m = pat.match(line)
        if m:
            apps.append({"id": int(m.group(1)), "name": m.group(2), "version": m.group(3)})
        elif line.strip():
            apps.append({"raw": line})
    json.dump(apps, open(out, "w"), indent=2)
except Exception as e:
    json.dump({"error": str(e)}, open(out, "w"), indent=2)
PY
  SUCCESSES+=("mas.json"); log "  ok -> mas.json"
else
  log "  skip: mas not installed (brew install mas)"
  echo '{"error":"mas not installed"}' > "$OUT/mas.json"
fi

# --- 7. manifest.json --------------------------------------------------------
log "writing manifest.json"
# Hand the success/failure lists to Python via temp files (most robust path)
SUCCESS_FILE="$(mktemp)"
FAILURE_FILE="$(mktemp)"
printf "%s\n" "${SUCCESSES[@]:-}" > "$SUCCESS_FILE"
printf "%s\n" "${FAILURES[@]:-}"  > "$FAILURE_FILE"

/usr/bin/python3 - "$OUT/manifest.json" "$TS" "$MODE" "$OUT" "$SUCCESS_FILE" "$FAILURE_FILE" <<'PY' 2>>"$LOG"
import json, sys, subprocess, platform
out, ts, mode, out_dir, sfile, ffile = sys.argv[1:7]

def read_list(path):
    return [l.strip() for l in open(path) if l.strip()]

def tool_ver(cmd, args=("--version",)):
    try:
        r = subprocess.run([cmd, *args], capture_output=True, text=True, timeout=5)
        line = (r.stdout or r.stderr).strip().splitlines()
        return line[0] if line else "<no output>"
    except FileNotFoundError:
        return "<not installed>"
    except Exception as e:
        return f"<error: {e}>"

manifest = {
    "schema_version": 1,
    "skill": "macos-inventory",
    "timestamp_utc": ts,
    "mode": mode,
    "hostname": platform.node(),
    "output_dir": out_dir,
    "successes": read_list(sfile),
    "failures":  read_list(ffile),
    "tools": {
        "brew": tool_ver("brew"),
        "pip3": tool_ver("pip3"),
        "npm":  tool_ver("npm"),
        "mas":  tool_ver("mas", ("version",)),
    },
}
with open(out, "w") as f:
    json.dump(manifest, f, indent=2)
PY
rm -f "$SUCCESS_FILE" "$FAILURE_FILE"

log "=== done ==="
log "successes: ${#SUCCESSES[@]}  failures: ${#FAILURES[@]}"
log "output: $OUT"
echo
echo "Inventory written to: $OUT"
echo "Successes: ${#SUCCESSES[@]}    Failures: ${#FAILURES[@]}"
echo "Tell Cowork: 'inventory done, output at $OUT'"
