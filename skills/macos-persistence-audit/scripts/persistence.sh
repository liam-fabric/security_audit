#!/usr/bin/env bash
# persistence.sh — capture macOS persistence mechanisms as JSON
#
# Usage:
#   bash persistence.sh [--baseline | --snapshot]
#
# Writes one JSON file (persistence.json) plus manifest.json + persistence.log
# into ~/SecurityAudit/{baseline,snapshots}/<timestamp>/.

set -u

AUDIT_DIR="${AUDIT_DIR:-$HOME/SecurityAudit}"
TS="$(date -u +%Y-%m-%dT%H-%M-%SZ)"
MODE="auto"

for arg in "$@"; do
  case "$arg" in
    --baseline) MODE="baseline" ;;
    --snapshot) MODE="snapshot" ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

if [ "$MODE" = "auto" ]; then
  if [ -z "$(ls -A "$AUDIT_DIR/baseline" 2>/dev/null)" ]; then MODE="baseline"; else MODE="snapshot"; fi
fi

OUT="$AUDIT_DIR/$MODE/$TS"
mkdir -p "$OUT"
LOG="$OUT/persistence.log"

log() { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG" >&2; }
log "=== macos-persistence-audit starting (mode=$MODE) ==="
log "output: $OUT"

/usr/bin/python3 - "$OUT/persistence.json" <<'PY' 2>>"$LOG" || true
import json, os, subprocess, glob, plistlib, time
out = __import__('sys').argv[1]

def run(cmd, timeout=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return type("R", (), {"returncode": -1, "stdout": "", "stderr": str(e)})()

def plist_entries(globs):
    """Read each plist matching globs, return summarized entries."""
    items = []
    for g in globs:
        for p in glob.glob(os.path.expanduser(g)):
            entry = {"path": p}
            try:
                st = os.stat(p)
                entry["mtime"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime))
                entry["size"] = st.st_size
            except Exception as e:
                entry["stat_error"] = str(e)
            try:
                with open(p, "rb") as f:
                    pl = plistlib.load(f)
                entry["label"]            = pl.get("Label")
                entry["program"]          = pl.get("Program") or (pl.get("ProgramArguments") or [None])[0]
                entry["program_args"]     = pl.get("ProgramArguments")
                entry["run_at_load"]      = pl.get("RunAtLoad")
                entry["keep_alive"]       = pl.get("KeepAlive")
                entry["start_interval"]   = pl.get("StartInterval")
                entry["start_calendar"]   = pl.get("StartCalendarInterval")
                entry["watch_paths"]      = pl.get("WatchPaths")
                entry["disabled"]         = pl.get("Disabled")
            except Exception as e:
                entry["plist_error"] = str(e)
            items.append(entry)
    items.sort(key=lambda x: x.get("path", ""))
    return items

def browser_chrome():
    paths = glob.glob(os.path.expanduser("~/Library/Application Support/Google/Chrome/*/Extensions"))
    exts = []
    for p in paths:
        if not os.path.isdir(p): continue
        profile = os.path.basename(os.path.dirname(p))
        for ext_id in os.listdir(p):
            ext_dir = os.path.join(p, ext_id)
            if not os.path.isdir(ext_dir): continue
            # extensions have version subdirs; pick the latest
            try:
                versions = sorted(os.listdir(ext_dir))
                version = versions[-1] if versions else None
                manifest = {}
                if version:
                    mf = os.path.join(ext_dir, version, "manifest.json")
                    if os.path.exists(mf):
                        manifest = json.load(open(mf))
                exts.append({
                    "profile": profile, "id": ext_id, "version": version,
                    "name": manifest.get("name"), "description": (manifest.get("description") or "")[:200],
                    "permissions": manifest.get("permissions"),
                })
            except Exception as e:
                exts.append({"profile": profile, "id": ext_id, "error": str(e)})
    return exts

def browser_firefox():
    profs = glob.glob(os.path.expanduser("~/Library/Application Support/Firefox/Profiles/*/extensions"))
    exts = []
    for p in profs:
        profile = os.path.basename(os.path.dirname(p))
        for name in os.listdir(p) if os.path.isdir(p) else []:
            full = os.path.join(p, name)
            exts.append({"profile": profile, "file": name,
                         "size": os.path.getsize(full) if os.path.exists(full) else None})
    return exts

def browser_safari():
    # Safari extension storage varies by version; capture obvious locations
    items = []
    for g in ["~/Library/Safari/Extensions",
              "~/Library/Containers/com.apple.Safari/Data/Library/Safari/AppExtensions"]:
        p = os.path.expanduser(g)
        if os.path.exists(p):
            try:
                items.append({"path": p, "contents": os.listdir(p)})
            except Exception as e:
                items.append({"path": p, "error": str(e)})
    return items

def login_items():
    r = run(["osascript", "-e",
             'tell application "System Events" to get the name of every login item'])
    if r.returncode == 0 and r.stdout.strip():
        return [s.strip() for s in r.stdout.strip().split(",")]
    return {"error": r.stderr.strip()[:500]} if r.returncode != 0 else []

def kextstat():
    r = run(["kextstat", "-l"])
    if r.returncode != 0:
        return {"error": r.stderr.strip()[:500]}
    rows = []
    for line in r.stdout.splitlines():
        parts = line.split(None, 5)
        if len(parts) >= 6 and parts[0] != "Index":
            rows.append({"index": parts[0], "refs": parts[1], "address": parts[2],
                         "size": parts[3], "wired": parts[4], "name": parts[5]})
    return rows

def crontab_user():
    r = run(["crontab", "-l"])
    if r.returncode != 0:
        # "no crontab" returns code 1 with that message — that's the expected case
        return {"empty": True, "stderr": r.stderr.strip()[:200]}
    return r.stdout.splitlines()

def sudoers_drops():
    p = "/etc/sudoers.d"
    if not os.path.isdir(p):
        return {"error": "not a directory"}
    try:
        return os.listdir(p)
    except PermissionError:
        return {"error": "permission denied (may need sudo)"}

def tcc_db_summary():
    # Light read-only sqlite query — won't work if SIP-protected
    out = {"user_db": None, "system_db": None}
    for label, path in [("user_db", os.path.expanduser("~/Library/Application Support/com.apple.TCC/TCC.db")),
                        ("system_db", "/Library/Application Support/com.apple.TCC/TCC.db")]:
        if not os.path.exists(path):
            out[label] = {"error": "not present"}
            continue
        r = run(["sqlite3", path, "SELECT service, client, auth_value FROM access;"], timeout=8)
        if r.returncode == 0:
            entries = []
            for line in r.stdout.splitlines():
                parts = line.split("|")
                if len(parts) >= 3:
                    entries.append({"service": parts[0], "client": parts[1], "auth_value": parts[2]})
            out[label] = entries
        else:
            out[label] = {"error": r.stderr.strip()[:200]}
    return out

data = {
    "launch_agents_user":     plist_entries(["~/Library/LaunchAgents/*.plist"]),
    "launch_agents_system":   plist_entries(["/Library/LaunchAgents/*.plist"]),
    "launch_daemons":         plist_entries(["/Library/LaunchDaemons/*.plist"]),
    "apple_system_agents":    plist_entries(["/System/Library/LaunchAgents/*.plist"]),
    "apple_system_daemons":   plist_entries(["/System/Library/LaunchDaemons/*.plist"]),
    "login_items":            login_items(),
    "cron_user":              crontab_user(),
    "sudoers_drops":          sudoers_drops(),
    "browser_chrome":         browser_chrome(),
    "browser_safari":         browser_safari(),
    "browser_firefox":        browser_firefox(),
    "kernel_extensions":      kextstat(),
    "tcc_db_summary":         tcc_db_summary(),
}

with open(out, "w") as f:
    json.dump(data, f, indent=2, default=str)
PY

# Manifest
/usr/bin/python3 - "$OUT/manifest.json" "$TS" "$MODE" "$OUT" <<'PY' 2>>"$LOG"
import json, sys, platform, os
out, ts, mode, out_dir = sys.argv[1:5]
manifest = {
    "schema_version": 1,
    "skill": "macos-persistence-audit",
    "timestamp_utc": ts,
    "mode": mode,
    "hostname": platform.node(),
    "output_dir": out_dir,
}
# Quick counts from persistence.json
pjson = os.path.join(out_dir, "persistence.json")
if os.path.exists(pjson):
    try:
        d = json.load(open(pjson))
        manifest["counts"] = {k: (len(v) if isinstance(v, list) else "n/a") for k, v in d.items()}
    except Exception as e:
        manifest["counts_error"] = str(e)
json.dump(manifest, open(out, "w"), indent=2)
PY

log "=== done ==="
echo
echo "Persistence audit written to: $OUT"
echo "Tell Cowork: 'persistence audit done, output at $OUT'"
