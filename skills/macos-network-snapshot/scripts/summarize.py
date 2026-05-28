#!/usr/bin/env python3
"""
summarize.py — summarize or diff a macos-network-snapshot.

Usage:
    python3 summarize.py <snapshot-dir>
    python3 summarize.py <baseline-dir> <snapshot-dir> --diff
"""
import json
import os
import sys


def load(p):
    if not os.path.exists(p): return None
    try: return json.load(open(p))
    except Exception as e: return {"_load_error": str(e)}


def header(text, ch="="):
    print()
    print(text)
    print(ch * min(len(text), 70))


def listener_key(row):
    return f"{row.get('command')}|{row.get('pid')}|{row.get('address')}"


def is_external_bind(addr):
    """True if listener accepts non-loopback connections."""
    if not addr: return False
    return not (addr.startswith("127.") or addr.startswith("[::1]"))


def summarize(snap_dir):
    data = load(os.path.join(snap_dir, "network.json")) or {}
    manifest = load(os.path.join(snap_dir, "manifest.json")) or {}

    header("macos-network-snapshot summary")
    print(f"  path:     {snap_dir}")
    print(f"  taken at: {manifest.get('timestamp_utc', '?')} UTC")

    # Listeners
    listeners = (data.get("listeners") or {}).get("rows", [])
    external = [r for r in listeners if is_external_bind(r.get("address", ""))]
    loopback = [r for r in listeners if not is_external_bind(r.get("address", ""))]
    header(f"Listeners — {len(listeners)} total ({len(external)} external-bound, {len(loopback)} loopback-only)")
    if external:
        print("  External-bound (accepts connections from network):")
        for r in external[:30]:
            print(f"    {r.get('command'):<20} pid={r.get('pid'):<6} {r.get('address')}")
    else:
        print("  No external-bound listeners.")

    # Established
    est = (data.get("tcp_established") or {}).get("rows", [])
    header(f"TCP established connections — {len(est)} total")
    # Aggregate by remote IP
    from collections import Counter
    remotes = Counter()
    for r in est:
        addr = r.get("address", "")
        if "->" in addr:
            _, _, remote = addr.partition("->")
            remote_ip = remote.split(":")[0]
            remotes[remote_ip] += 1
    for ip, n in remotes.most_common(15):
        print(f"  {n:>3}x  {ip}")

    # DNS
    resolvers = (data.get("dns_resolvers") or {}).get("resolvers", [])
    header(f"DNS resolvers — {len(resolvers)}")
    for r in resolvers:
        print(f"  {r}")

    # pfctl
    pf = data.get("pfctl_rules") or {}
    rules = pf.get("stdout") or []
    if pf.get("needs_sudo"):
        print(f"\n  pfctl_rules: needs sudo to read (consider re-running with sudo for full coverage)")
    else:
        header(f"pfctl rules — {len(rules)}")
        for line in rules[:20]:
            print(f"  {line}")
        if not rules:
            print("  (empty — normal on consumer Macs)")

    # ARP
    arp = data.get("arp", [])
    if isinstance(arp, list):
        header(f"ARP cache — {len(arp)} entries")
        for r in arp[:10]:
            print(f"  {r.get('ip'):<16} {r.get('mac')}  on {r.get('interface')}")


def diff_listeners(base, snap):
    bm = {listener_key(r): r for r in base}
    sm = {listener_key(r): r for r in snap}
    added   = [sm[k] for k in sm if k not in bm]
    removed = [bm[k] for k in bm if k not in sm]
    return added, removed


def diff(baseline_dir, snap_dir):
    base = load(os.path.join(baseline_dir, "network.json")) or {}
    snap = load(os.path.join(snap_dir, "network.json")) or {}

    header("macos-network-snapshot DIFF")
    print(f"  baseline: {baseline_dir}")
    print(f"  snapshot: {snap_dir}")

    # Listeners diff
    b_listeners = (base.get("listeners") or {}).get("rows", [])
    s_listeners = (snap.get("listeners") or {}).get("rows", [])
    added, removed = diff_listeners(b_listeners, s_listeners)
    header(f"NEW listeners since baseline ({len(added)})", ch="-")
    for r in added:
        ext_flag = " ⚠ external-bound" if is_external_bind(r.get("address", "")) else ""
        print(f"  + {r.get('command'):<20} pid={r.get('pid'):<6} {r.get('address')}{ext_flag}")
    header(f"REMOVED listeners since baseline ({len(removed)})", ch="-")
    for r in removed:
        print(f"  - {r.get('command'):<20} pid={r.get('pid'):<6} {r.get('address')}")

    # DNS diff
    br = set((base.get("dns_resolvers") or {}).get("resolvers", []))
    sr = set((snap.get("dns_resolvers") or {}).get("resolvers", []))
    new_r = sorted(sr - br)
    gone_r = sorted(br - sr)
    if new_r or gone_r:
        header(f"DNS resolver changes", ch="-")
        for n in new_r: print(f"  + {n}")
        for n in gone_r: print(f"  - {n}")
    else:
        print("\n  DNS resolvers: unchanged")

    # pf diff
    bp = (base.get("pfctl_rules") or {}).get("stdout") or []
    sp = (snap.get("pfctl_rules") or {}).get("stdout") or []
    if bp != sp:
        header("pfctl rules changed", ch="-")
        print(f"  baseline had {len(bp)} rules; snapshot has {len(sp)}")


def main():
    args = sys.argv[1:]
    if "--diff" in args:
        args.remove("--diff")
        if len(args) != 2: sys.exit(__doc__.strip())
        diff(args[0], args[1])
    elif len(args) == 1:
        summarize(args[0])
    else:
        sys.exit(__doc__.strip())


if __name__ == "__main__":
    main()
