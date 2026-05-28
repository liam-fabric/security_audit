#!/usr/bin/env bash
# network.sh — capture macOS network state as JSON
#
# Usage:
#   bash network.sh [--baseline | --snapshot]

set -u

AUDIT_DIR="${AUDIT_DIR:-$HOME/SecurityAudit}"
TS="$(date -u +%Y-%m-%dT%H-%M-%SZ)"
MODE="auto"

for arg in "$@"; do
  case "$arg" in
    --baseline) MODE="baseline" ;;
    --snapshot) MODE="snapshot" ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "Unknown arg: $arg" >&2; exit 2 ;;
  esac
done

if [ "$MODE" = "auto" ]; then
  if [ -z "$(ls -A "$AUDIT_DIR/baseline" 2>/dev/null)" ]; then MODE="baseline"; else MODE="snapshot"; fi
fi

OUT="$AUDIT_DIR/$MODE/$TS"
mkdir -p "$OUT"
LOG="$OUT/network.log"

log() { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG" >&2; }
log "=== macos-network-snapshot starting (mode=$MODE) ==="

/usr/bin/python3 - "$OUT/network.json" <<'PY' 2>>"$LOG" || true
import json, subprocess, sys, os
out = sys.argv[1]

def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r
    except Exception as e:
        return type("R", (), {"returncode": -1, "stdout": "", "stderr": str(e)})()

def parse_lsof(output):
    """Parse `lsof -i -nP` output into rows."""
    lines = output.splitlines()
    if not lines: return []
    # lsof header: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
    header_idx = 0
    for i, l in enumerate(lines):
        if l.startswith("COMMAND"):
            header_idx = i; break
    rows = []
    for line in lines[header_idx + 1:]:
        parts = line.split(None, 8)
        if len(parts) < 9: continue
        cmd, pid, user, fd, type_, device, sizeoff, node, name = parts
        # split name into address + state
        state = None
        addr = name
        if " (" in name:
            addr, _, rest = name.partition(" (")
            state = rest.rstrip(")")
        rows.append({"command": cmd, "pid": pid, "user": user, "fd": fd, "type": type_,
                     "node": node, "address": addr, "state": state})
    return rows

def listeners():
    r = run(["lsof", "-iTCP", "-sTCP:LISTEN", "-nP"])
    return {"rows": parse_lsof(r.stdout), "stderr": r.stderr.strip()[:500] if r.returncode != 0 else None}

def tcp_established():
    r = run(["lsof", "-iTCP", "-sTCP:ESTABLISHED", "-nP"])
    return {"rows": parse_lsof(r.stdout), "stderr": r.stderr.strip()[:500] if r.returncode != 0 else None}

def udp_open():
    r = run(["lsof", "-iUDP", "-nP"])
    return {"rows": parse_lsof(r.stdout), "stderr": r.stderr.strip()[:500] if r.returncode != 0 else None}

def cmd_text(cmd, **kw):
    r = run(cmd, **kw)
    return {"stdout": r.stdout, "stderr": r.stderr.strip()[:500], "returncode": r.returncode}

def pfctl_rules():
    """Try without sudo first; report the failure if needed."""
    r = run(["pfctl", "-s", "rules"])
    return {"stdout": r.stdout.splitlines(), "stderr": r.stderr.strip()[:500], "needs_sudo": r.returncode != 0 and "Permission denied" in r.stderr}

def dns_resolvers():
    r = run(["scutil", "--dns"])
    # Light parse: extract every "nameserver[<n>] : <ip>" line
    nameservers = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("nameserver["):
            _, _, val = line.partition(":")
            ns = val.strip()
            if ns: nameservers.append(ns)
    nameservers = sorted(set(nameservers))
    return {"resolvers": nameservers, "raw": r.stdout, "stderr": r.stderr.strip()[:200]}

def interfaces():
    return cmd_text(["ifconfig", "-a"])

def routing():
    return cmd_text(["netstat", "-nr", "-f", "inet"])

def arp_table():
    r = run(["arp", "-an"])
    rows = []
    for line in r.stdout.splitlines():
        # "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "at":
            ip = parts[1].strip("()")
            mac = parts[3]
            iface = parts[5] if len(parts) > 5 else None
            rows.append({"ip": ip, "mac": mac, "interface": iface})
    return rows

data = {
    "listeners":         listeners(),
    "tcp_established":   tcp_established(),
    "udp_open":          udp_open(),
    "netstat_tcp":       cmd_text(["netstat", "-an", "-p", "tcp"]),
    "netstat_udp":       cmd_text(["netstat", "-an", "-p", "udp"]),
    "dns_resolvers":     dns_resolvers(),
    "interfaces":        interfaces(),
    "pfctl_rules":       pfctl_rules(),
    "routing":           routing(),
    "arp":               arp_table(),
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
    "skill": "macos-network-snapshot",
    "timestamp_utc": ts,
    "mode": mode,
    "hostname": platform.node(),
    "output_dir": out_dir,
}
njson = os.path.join(out_dir, "network.json")
if os.path.exists(njson):
    try:
        d = json.load(open(njson))
        manifest["counts"] = {
            "listeners":       len(d.get("listeners", {}).get("rows", [])) if isinstance(d.get("listeners"), dict) else "n/a",
            "tcp_established": len(d.get("tcp_established", {}).get("rows", [])) if isinstance(d.get("tcp_established"), dict) else "n/a",
            "udp_open":        len(d.get("udp_open", {}).get("rows", [])) if isinstance(d.get("udp_open"), dict) else "n/a",
            "dns_resolvers":   len(d.get("dns_resolvers", {}).get("resolvers", [])) if isinstance(d.get("dns_resolvers"), dict) else "n/a",
            "arp":             len(d.get("arp", [])) if isinstance(d.get("arp"), list) else "n/a",
        }
    except Exception as e:
        manifest["counts_error"] = str(e)
json.dump(manifest, open(out, "w"), indent=2)
PY

log "=== done ==="
echo
echo "Network snapshot written to: $OUT"
echo "Tell Cowork: 'network snapshot done, output at $OUT'"
