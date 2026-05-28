#!/usr/bin/env python3
"""
summarize.py — print a concise summary of a macos-inventory snapshot.

Usage:
    python3 summarize.py /path/to/snapshot/dir

The snapshot dir is one written by inventory.sh — it contains manifest.json
and a JSON file per source (applications.json, brew_formulas.json, etc.).
"""
import json
import os
import sys
from datetime import datetime, timezone


def load(path):
    if not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        return {"_load_error": str(e)}


def header(text, ch="="):
    print()
    print(text)
    print(ch * min(len(text), 70))


def fmt_count(label, count, total=None):
    if total is None:
        print(f"  {label:.<40} {count}")
    else:
        print(f"  {label:.<40} {count} / {total}")


def main(snapshot_dir):
    if not os.path.isdir(snapshot_dir):
        sys.exit(f"Not a directory: {snapshot_dir}")

    manifest = load(os.path.join(snapshot_dir, "manifest.json")) or {}
    header("macos-inventory snapshot summary")
    print(f"  path:      {snapshot_dir}")
    print(f"  hostname:  {manifest.get('hostname', '?')}")
    print(f"  mode:      {manifest.get('mode', '?')}")
    print(f"  taken at:  {manifest.get('timestamp_utc', '?')} UTC")
    succ = manifest.get("successes", [])
    fail = manifest.get("failures", [])
    print(f"  captured:  {len(succ)} succeeded, {len(fail)} failed")
    if fail:
        print(f"             failed: {', '.join(fail)}")

    # --- system -----------------------------------------------------------
    system = load(os.path.join(snapshot_dir, "system.json"))
    if system:
        header("System")
        sv = system.get("sw_vers", {})
        print(f"  {sv.get('product_name', 'macOS')} {sv.get('product_version', '')} "
              f"(build {sv.get('build_version', '')})  {system.get('arch', '')}")
        if system.get("uptime"):
            print(f"  uptime: {system['uptime']}")

    # --- applications -----------------------------------------------------
    apps_blob = load(os.path.join(snapshot_dir, "applications.json"))
    if apps_blob and isinstance(apps_blob, dict) and "SPApplicationsDataType" in apps_blob:
        apps = apps_blob["SPApplicationsDataType"]
        header(f"Applications ({len(apps)} total)")
        # Surface anything immediately interesting
        unsigned = [a for a in apps if a.get("signed_by") == "Not signed"
                                       or a.get("signed_by") == "No"
                                       or a.get("signed_by") is None
                                       and a.get("obtained_from") in ("unknown", None)]
        in_home = [a for a in apps if isinstance(a.get("path"), str) and a["path"].startswith("/Users/")]
        old_apps = []
        for a in apps:
            lm = a.get("lastModified")
            if isinstance(lm, str):
                try:
                    dt = datetime.fromisoformat(lm.replace("Z", "+00:00"))
                    age_days = (datetime.now(timezone.utc) - dt).days
                    if age_days > 730:
                        old_apps.append((a.get("_name", "?"), age_days))
                except Exception:
                    pass
        fmt_count("unsigned / unknown signer", len(unsigned), len(apps))
        fmt_count("installed under /Users/", len(in_home), len(apps))
        fmt_count("last modified > 2 years ago", len(old_apps), len(apps))
        if old_apps[:5]:
            print("    oldest (sample):")
            for name, age in sorted(old_apps, key=lambda x: -x[1])[:5]:
                print(f"      - {name}  ({age} days)")

    # --- brew -------------------------------------------------------------
    bf = load(os.path.join(snapshot_dir, "brew_formulas.json"))
    bc = load(os.path.join(snapshot_dir, "brew_casks.json"))
    if isinstance(bf, list) or isinstance(bc, list):
        header("Homebrew")
        if isinstance(bf, list):
            fmt_count("formulas", len(bf))
        elif isinstance(bf, dict) and "error" in bf:
            print(f"  formulas: <{bf['error']}>")
        if isinstance(bc, list):
            fmt_count("casks", len(bc))
        elif isinstance(bc, dict) and "error" in bc:
            print(f"  casks:    <{bc['error']}>")

    # --- pip --------------------------------------------------------------
    pip_blob = load(os.path.join(snapshot_dir, "pip.json"))
    if isinstance(pip_blob, dict) and "error" not in pip_blob:
        header("Python packages (pip)")
        for binary, pkgs in pip_blob.items():
            if isinstance(pkgs, list):
                fmt_count(os.path.basename(binary), len(pkgs))
            elif isinstance(pkgs, dict) and "error" in pkgs:
                print(f"  {binary}: <{pkgs['error']}>")

    # --- npm --------------------------------------------------------------
    npm_blob = load(os.path.join(snapshot_dir, "npm_global.json"))
    if isinstance(npm_blob, dict) and "dependencies" in npm_blob:
        deps = npm_blob["dependencies"] or {}
        header("npm globals")
        fmt_count("packages", len(deps))
        if deps:
            print("    " + ", ".join(sorted(deps.keys())[:20])
                  + (" ..." if len(deps) > 20 else ""))

    # --- mas --------------------------------------------------------------
    mas_blob = load(os.path.join(snapshot_dir, "mas.json"))
    if isinstance(mas_blob, list):
        header("Mac App Store")
        fmt_count("apps", len(mas_blob))

    header("Underlying files", ch="-")
    for name in sorted(os.listdir(snapshot_dir)):
        full = os.path.join(snapshot_dir, name)
        if os.path.isfile(full):
            size = os.path.getsize(full)
            print(f"  {name:<26} {size:>10} bytes")

    header("Next steps", ch="-")
    print("  cve-lookup       — query NVD/OSV against this inventory")
    print("  xlsx             — turn into a sortable spreadsheet for the user")
    print("  diff with baseline (if this is a snapshot)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip())
    main(sys.argv[1])
