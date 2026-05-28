#!/usr/bin/env python3
"""
diff.py — compare two macos-inventory snapshot directories.

Usage:
    python3 diff.py <baseline-dir> <snapshot-dir>
    python3 diff.py --latest   # auto-finds baseline + most recent snapshot

Output: a human-readable diff of new/removed/updated packages across all
sources (applications, brew, pip, npm, MAS). Also writes diff.json to the
snapshot directory.

Useful for routine monthly checks: run inventory.sh --snapshot, then this
script to see exactly what changed since the baseline.
"""
import json
import os
import sys
import glob
from datetime import datetime, timezone


# ── Helpers ───────────────────────────────────────────────────────────────────

def load_json(path: str) -> object:
    try:
        return json.load(open(path))
    except Exception:
        return None


def find_dirs(audit_dir: str):
    """Return (baseline_dir, snapshot_dir) using the most recent of each."""
    baseline_dirs = sorted(glob.glob(os.path.join(audit_dir, "baseline", "*")))
    snapshot_dirs = sorted(glob.glob(os.path.join(audit_dir, "snapshots", "*")))
    if not baseline_dirs:
        sys.exit("No baseline found. Run: bash inventory.sh --baseline")
    if not snapshot_dirs:
        sys.exit("No snapshots found. Run: bash inventory.sh --snapshot")
    return baseline_dirs[0], snapshot_dirs[-1]


# ── Source-specific extractors ────────────────────────────────────────────────

def extract_apps(d: str) -> dict:
    """Return {name: version} for all applications."""
    raw = load_json(os.path.join(d, "applications.json"))
    if not raw:
        return {}
    apps = raw.get("SPApplicationsDataType", []) if isinstance(raw, dict) else raw
    out = {}
    for a in apps:
        if isinstance(a, dict) and "_name" in a:
            out[a["_name"]] = a.get("version", "?")
    return out


def extract_brew(d: str, fname: str) -> dict:
    """Return {name: version_string} for brew formulas or casks."""
    raw = load_json(os.path.join(d, fname))
    if not raw or not isinstance(raw, list):
        return {}
    return {
        p["name"]: ", ".join(p.get("versions", ["?"]))
        for p in raw if isinstance(p, dict) and "name" in p
    }


def extract_pip(d: str) -> dict:
    """Return {name: version} for pip packages (merged across all binaries)."""
    raw = load_json(os.path.join(d, "pip.json"))
    if not raw or not isinstance(raw, dict):
        return {}
    out = {}
    for binary, pkgs in raw.items():
        if isinstance(pkgs, list):
            for p in pkgs:
                if isinstance(p, dict) and "name" in p:
                    out[p["name"].lower()] = p.get("version", "?")
    return out


def extract_npm(d: str) -> dict:
    """Return {name: version} for global npm packages."""
    raw = load_json(os.path.join(d, "npm_global.json"))
    if not raw or "dependencies" not in raw:
        return {}
    return {
        name: info.get("version", "?")
        for name, info in (raw["dependencies"] or {}).items()
        if isinstance(info, dict)
    }


def extract_mas(d: str) -> dict:
    """Return {name: version} for MAS apps."""
    raw = load_json(os.path.join(d, "mas.json"))
    if not raw or not isinstance(raw, list):
        return {}
    return {
        a["name"]: a.get("version", "?")
        for a in raw if isinstance(a, dict) and "name" in a
    }


# ── Diff engine ───────────────────────────────────────────────────────────────

def diff_source(label: str, before: dict, after: dict) -> dict:
    """Compare two {name: version} dicts and return a structured diff."""
    added   = {k: after[k]  for k in after  if k not in before}
    removed = {k: before[k] for k in before if k not in after}
    changed = {
        k: {"from": before[k], "to": after[k]}
        for k in before
        if k in after and before[k] != after[k]
    }
    return {
        "source": label,
        "added":   added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": sum(1 for k in before if k in after and before[k] == after[k]),
    }


def render_diff(results: list, baseline_ts: str, snapshot_ts: str) -> str:
    lines = [
        "# Inventory diff",
        "",
        f"Baseline:  {baseline_ts}",
        f"Snapshot:  {snapshot_ts}",
        "",
    ]

    total_added = total_removed = total_changed = 0
    for r in results:
        a, rem, c = len(r["added"]), len(r["removed"]), len(r["changed"])
        total_added += a; total_removed += rem; total_changed += c

    lines.append(
        f"**Summary:** {total_added} added, {total_removed} removed, "
        f"{total_changed} version changes across all sources."
    )
    lines.append("")

    for r in results:
        label = r["source"]
        added, removed, changed = r["added"], r["removed"], r["changed"]
        if not (added or removed or changed):
            lines.append(f"## {label} — no changes ({r['unchanged_count']} packages)")
            continue

        lines.append(f"## {label}")
        lines.append("")

        if added:
            lines.append(f"### New ({len(added)})")
            for name in sorted(added):
                lines.append(f"- **{name}** {added[name]}")
            lines.append("")

        if removed:
            lines.append(f"### Removed ({len(removed)})")
            for name in sorted(removed):
                lines.append(f"- ~~{name}~~ (was {removed[name]})")
            lines.append("")

        if changed:
            lines.append(f"### Updated ({len(changed)})")
            for name in sorted(changed):
                lines.append(f"- **{name}**: {changed[name]['from']} → {changed[name]['to']}")
            lines.append("")

    return "\n".join(lines)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    audit_dir = os.environ.get("AUDIT_DIR", os.path.expanduser("~/SecurityAudit"))

    if "--latest" in sys.argv:
        baseline_dir, snapshot_dir = find_dirs(audit_dir)
    elif len(sys.argv) == 3:
        baseline_dir, snapshot_dir = sys.argv[1], sys.argv[2]
    else:
        sys.exit(__doc__.strip())

    for d in (baseline_dir, snapshot_dir):
        if not os.path.isdir(d):
            sys.exit(f"Not a directory: {d}")

    baseline_ts = os.path.basename(baseline_dir)
    snapshot_ts = os.path.basename(snapshot_dir)

    print(f"Comparing:")
    print(f"  baseline: {baseline_dir}")
    print(f"  snapshot: {snapshot_dir}")
    print()

    sources = [
        ("Applications",      extract_apps(baseline_dir),              extract_apps(snapshot_dir)),
        ("Homebrew formulas", extract_brew(baseline_dir, "brew_formulas.json"), extract_brew(snapshot_dir, "brew_formulas.json")),
        ("Homebrew casks",    extract_brew(baseline_dir, "brew_casks.json"),    extract_brew(snapshot_dir, "brew_casks.json")),
        ("pip",               extract_pip(baseline_dir),               extract_pip(snapshot_dir)),
        ("npm (global)",      extract_npm(baseline_dir),               extract_npm(snapshot_dir)),
        ("Mac App Store",     extract_mas(baseline_dir),               extract_mas(snapshot_dir)),
    ]

    results = [diff_source(label, before, after) for label, before, after in sources]

    md = render_diff(results, baseline_ts, snapshot_ts)
    print(md)

    # Write outputs to the snapshot dir
    out_json = os.path.join(snapshot_dir, "diff.json")
    out_md   = os.path.join(snapshot_dir, "diff.md")
    with open(out_json, "w") as f:
        json.dump({
            "baseline": baseline_dir,
            "snapshot": snapshot_dir,
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "sources": results,
        }, f, indent=2)
    with open(out_md, "w") as f:
        f.write(md)

    print()
    print(f"Written: {out_json}")
    print(f"Written: {out_md}")


if __name__ == "__main__":
    main()
