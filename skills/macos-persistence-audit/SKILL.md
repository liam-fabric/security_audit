---
name: macos-persistence-audit
description: Enumerates every macOS persistence mechanism that could survive a reboot — LaunchAgents (user + system), LaunchDaemons, login items, cron jobs, sudoers drop-ins, browser extensions (Chrome / Safari / Firefox), kernel extensions — and writes structured JSON snapshots into the user's SecurityAudit folder for diffing against a baseline. Use this skill whenever the user asks to audit persistence, check what auto-starts on their Mac, look for hidden launch agents, scan for browser extension malware, find what's running at login, check kernel extensions, look for stealth boot items, or audit anything that might be persisting after they think they uninstalled it. Trigger even on casual phrasings like "what's auto-starting on my Mac", "any sketchy startup items", "did I get something installed I didn't ask for". Do NOT trigger for general process inspection (use Activity Monitor or a network-focused skill instead).
---

# macos-persistence-audit

Capture every place macOS lets software hide for persistence and write it as JSON into `~/SecurityAudit/`. The output is designed to be diffed against a baseline — anything *new* since the baseline is the interesting signal.

## Why this exists

A baseline snapshot of persistence mechanisms turns a noisy problem (hundreds of legit auto-starts on a normal Mac) into a manageable one (anything that wasn't in your baseline). Cowork's shell runs in Linux, so the actual enumeration happens via a script on the user's Mac; Cowork parses the JSON afterward.

## How to invoke

1. **Confirm `~/SecurityAudit/` is mounted.** Required — the script has nowhere to write otherwise.

2. **Pick a mode.** `--baseline` (first capture / explicit reset) or `--snapshot` (routine re-run, default if a baseline exists).

3. **Deploy the script — one shell call.** The skill bundles `scripts/deploy.sh`:

   ```bash
   bash <SKILL-DIR>/scripts/deploy.sh <AUDIT-DIR>
   ```

   On success it prints `DEPLOYED: ...` and exits 0. Trust the exit code — if non-zero, surface the error and stop.

4. **Tell the user the exact command.** Use the `~/SecurityAudit/` path on their Mac:

   ```bash
   bash ~/SecurityAudit/persistence.sh --baseline   # or --snapshot
   ```

   Takes 5-15 seconds (much faster than inventory; mostly directory listings and plist parsing).

5. **Wait for them to confirm.** Don't try to run the script from the Cowork sandbox — macOS-only commands.

6. **Parse and report.** Run `scripts/summarize.py <path-to-output-dir>` for the structured summary. If a baseline exists, also run `scripts/summarize.py <baseline> <snapshot> --diff` for the new-since-baseline view (the actually-interesting cut).

## What the script captures

Single output file per snapshot: `persistence.json`, plus `manifest.json` and `persistence.log`.

| Section | Source | What it tells you |
|---------|--------|-------------------|
| `launch_agents_user` | `~/Library/LaunchAgents/*.plist` | User-level auto-starts (most common adware foothold) |
| `launch_agents_system` | `/Library/LaunchAgents/*.plist` | Admin-installed auto-starts for all users |
| `launch_daemons` | `/Library/LaunchDaemons/*.plist` | System daemons (root-level persistence) |
| `apple_system_agents` | `/System/Library/LaunchAgents/*.plist` | Apple's own — should be unchanged across baselines |
| `apple_system_daemons` | `/System/Library/LaunchDaemons/*.plist` | Same — Apple's; useful for diffing OS updates |
| `login_items` | `osascript` query of System Events | GUI login items (Settings → Login Items) |
| `cron_user` | `crontab -l` | Per-user cron (rare on modern macOS, suspicious if present) |
| `sudoers_drops` | `/etc/sudoers.d/` listing | Anything granting sudo privileges |
| `browser_chrome` | `~/Library/Application Support/Google/Chrome/Default/Extensions/` | Installed Chrome extensions |
| `browser_safari` | `~/Library/Safari/Extensions/` + `~/Library/Containers/.../Extensions/` | Safari extensions |
| `browser_firefox` | `~/Library/Application Support/Firefox/Profiles/*/extensions/` | Firefox extensions |
| `kernel_extensions` | `kextstat -l` | Loaded kernel extensions (less relevant on Apple Silicon, still worth tracking) |
| `tcc_db_summary` | `sqlite3` of TCC databases (if readable) | Privacy permission grants (camera/mic/files/etc.) |

For each plist, the script captures: program path, run-at-load flag, schedule type, and the file's last-modified time. Each entry includes the plist's filename so you can diff cleanly.

## Diff mode

`summarize.py <baseline-dir> <snapshot-dir> --diff` produces three sections:

1. **Added since baseline** — the high-signal section. Anything new is worth investigating.
2. **Removed since baseline** — usually benign (you uninstalled something) but flag if unexpected.
3. **Changed (same name, different content)** — typically OS updates of Apple plists; check non-Apple ones carefully.

In chat, **lead with the Added section** — that's where threats live. The Apple plist churn is noise and should be folded under a "no concerns" summary.

## Synthesis guidance (don't just dump JSON)

After running summarize.py, look for:
- **Programs pointing to obscure paths** — `/tmp/`, `~/Library/Caches/`, hidden `.app` bundles. Legit software stays in `/Applications/` or `/usr/local/`.
- **Recently-modified non-Apple plists.** A LaunchAgent that appeared in the last 30 days without you remembering an install warrants codesign checking.
- **Browser extensions without recognizable names.** Browser-borne adware is the modern equivalent of toolbar malware.
- **TCC grants for unusual apps.** A small CLI tool with full-disk access is a red flag.

End every chat reply with a "Quick Wins" actionable list — what to remove, what to verify, what to investigate further.

## What NOT to do

- Don't create supplementary documentation files (README/SETUP_COMPLETE/etc.) in the audit folder. The chat reply is the user-facing artifact.
- Don't narrate the deploy without running deploy.sh. The script's exit code is the source of truth.
- Don't dump the entire persistence.json into chat — it's hundreds of entries on a normal Mac. Summarize and call out specifics.

## Handoff

After the persistence summary, the natural next moves are:
- **cve-lookup** — pipe the inventory in for vulnerability checks
- **macos-network-snapshot** — orthogonal scan, usually run in same session
- **xlsx** — export the persistence inventory to a sortable sheet
