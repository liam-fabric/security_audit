#!/usr/bin/env python3
"""
summarize.py — summarize or diff a macos-persistence-audit snapshot.

Usage:
    python3 summarize.py <snapshot-dir>                          # single-snapshot summary
    python3 summarize.py <baseline-dir> <snapshot-dir> --diff    # diff mode (new-since-baseline)
"""
import json
import os
import sys


def load(path):
    if not os.path.exists(path):
        return None
    try:
        return json.load(open(path))
    except Exception as e:
        return {"_load_error": str(e)}


def header(text, ch="="):
    print()
    print(text)
    print(ch * min(len(text), 70))


def entry_key(e):
    """Stable identifier for diffing — uses path/id/label as available."""
    if not isinstance(e, dict): return str(e)
    return e.get("path") or e.get("id") or e.get("label") or json.dumps(e, sort_keys=True)[:120]


def summarize(snapshot_dir):
    data = load(os.path.join(snapshot_dir, "persistence.json")) or {}
    manifest = load(os.path.join(snapshot_dir, "manifest.json")) or {}

    header("macos-persistence-audit summary")
    print(f"  path:      {snapshot_dir}")
    print(f"  mode:      {manifest.get('mode', '?')}")
    print(f"  taken at:  {manifest.get('timestamp_utc', '?')} UTC")

    for section in ["launch_agents_user", "launch_agents_system", "launch_daemons",
                    "apple_system_agents", "apple_system_daemons",
                    "browser_chrome", "browser_safari", "browser_firefox",
                    "kernel_extensions"]:
        items = data.get(section)
        if isinstance(items, list):
            print(f"  {section:.<35} {len(items)}")
        elif isinstance(items, dict) and "error" in items:
            print(f"  {section:.<35} <{items['error']}>")

    # Login items
    li = data.get("login_items")
    if isinstance(li, list):
        print(f"  login_items........................ {len(li)}")
        if li: print("    " + ", ".join(li))
    elif isinstance(li, dict):
        print(f"  login_items........................ <{li.get('error', 'unknown')}>")

    # Cron
    cron = data.get("cron_user")
    if isinstance(cron, list) and cron:
        header("User cron")
        for line in cron[:20]:
            print(f"  {line}")
    elif isinstance(cron, dict) and cron.get("empty"):
        print(f"  cron_user.......................... (empty — normal)")

    # Sudoers
    s = data.get("sudoers_drops")
    if isinstance(s, list):
        if s:
            header("sudoers.d drops (review carefully)")
            for n in s: print(f"  /etc/sudoers.d/{n}")
        else:
            print(f"  sudoers_drops...................... (empty — normal)")
    elif isinstance(s, dict):
        print(f"  sudoers_drops...................... <{s.get('error')}>")

    # High-signal: non-Apple launch agents/daemons
    header("Non-Apple launch agents & daemons (highest signal)")
    for section in ["launch_agents_user", "launch_agents_system", "launch_daemons"]:
        items = data.get(section, [])
        if not isinstance(items, list): continue
        if not items:
            print(f"  ({section}: none)")
            continue
        print(f"\n  {section} ({len(items)}):")
        for e in items[:30]:
            label = e.get("label", "<no label>")
            program = e.get("program") or "?"
            mtime = e.get("mtime", "?")
            print(f"    - {label}")
            print(f"        program: {program}")
            print(f"        mtime:   {mtime}")

    # Browser extensions
    chrome = data.get("browser_chrome", [])
    if isinstance(chrome, list) and chrome:
        header("Chrome extensions")
        for ext in chrome:
            name = ext.get("name") or ext.get("id", "<unknown>")
            perms = ext.get("permissions") or []
            perms_str = ", ".join(perms[:4]) + (" ..." if len(perms) > 4 else "")
            print(f"  - {name}  v{ext.get('version','?')}")
            if perms_str: print(f"      perms: {perms_str}")


def diff(baseline_dir, snapshot_dir):
    base = load(os.path.join(baseline_dir, "persistence.json")) or {}
    snap = load(os.path.join(snapshot_dir, "persistence.json")) or {}

    header("macos-persistence-audit DIFF")
    print(f"  baseline: {baseline_dir}")
    print(f"  snapshot: {snapshot_dir}")

    added_all   = {}
    removed_all = {}
    changed_all = {}

    SECTIONS = ["launch_agents_user", "launch_agents_system", "launch_daemons",
                "apple_system_agents", "apple_system_daemons",
                "browser_chrome", "browser_safari", "browser_firefox",
                "kernel_extensions", "login_items", "sudoers_drops"]

    for section in SECTIONS:
        bs = base.get(section, [])
        ss = snap.get(section, [])
        if not isinstance(bs, list) or not isinstance(ss, list):
            continue
        bm = {entry_key(e): e for e in bs}
        sm = {entry_key(e): e for e in ss}
        added   = [sm[k] for k in sm if k not in bm]
        removed = [bm[k] for k in bm if k not in sm]
        changed = [(bm[k], sm[k]) for k in sm if k in bm and bm[k] != sm[k]]
        if added:   added_all[section]   = added
        if removed: removed_all[section] = removed
        if changed: changed_all[section] = changed

    header(f"ADDED since baseline ({sum(len(v) for v in added_all.values())} items)", ch="-")
    if not added_all:
        print("  (nothing new — clean diff)")
    for section, items in added_all.items():
        print(f"\n  {section}:")
        for e in items:
            label = e.get("label") if isinstance(e, dict) else str(e)
            prog = e.get("program") if isinstance(e, dict) else None
            print(f"    + {label or '<no label>'}")
            if prog: print(f"        program: {prog}")

    header(f"REMOVED since baseline ({sum(len(v) for v in removed_all.values())} items)", ch="-")
    for section, items in removed_all.items():
        print(f"\n  {section}:")
        for e in items[:20]:
            label = e.get("label") if isinstance(e, dict) else str(e)
            print(f"    - {label or '<no label>'}")

    header(f"CHANGED (same name, different content) — {sum(len(v) for v in changed_all.values())}", ch="-")
    apple_changed = sum(len(changed_all.get(s, [])) for s in ["apple_system_agents", "apple_system_daemons"])
    nonapple_changed = sum(len(v) for k, v in changed_all.items() if k not in ["apple_system_agents", "apple_system_daemons"])
    if apple_changed:
        print(f"  {apple_changed} Apple-shipped plist changes — typically OS update churn, low signal.")
    for section, pairs in changed_all.items():
        if section in ["apple_system_agents", "apple_system_daemons"]: continue
        print(f"\n  {section} ({len(pairs)} changed):")
        for old, new in pairs[:10]:
            print(f"    ~ {new.get('label') or new.get('path', '?')}")


def main():
    args = sys.argv[1:]
    if "--diff" in args:
        args.remove("--diff")
        if len(args) != 2:
            sys.exit(__doc__.strip())
        diff(args[0], args[1])
    elif len(args) == 1:
        summarize(args[0])
    else:
        sys.exit(__doc__.strip())


if __name__ == "__main__":
    main()
