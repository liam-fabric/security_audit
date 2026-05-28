# security_audit

Personal device security audit toolkit for macOS. Built for AI-assisted engineers dealing with the current wave of supply-chain, credential, and device-targeting attacks.

## What this is

A set of shell scripts and Python tools (packaged as Cowork skills) that run a structured security baseline on a Mac, produce JSON artifacts, and generate a Word report. Designed to be run on your own machine — no agents, no cloud uploads, everything stays local.

## Skills (in `skills/`)

| Skill | What it does | Typical runtime |
|---|---|---|
| `macos-inventory` | Captures installed apps, Homebrew, pip, npm, MAS packages | ~15 sec |
| `macos-persistence-audit` | Scans all LaunchAgents/LaunchDaemons, Chrome extensions | ~10 sec |
| `macos-network-snapshot` | Active listeners, TCP connections, DNS resolver | ~5 sec |
| `cve-lookup` | Queries OSV.dev for CVEs in pip + npm packages | ~30 sec |
| `malware-scan-report` | ClamAV + Lynis scan, KnockKnock instructions | 5 min (fast) / hours (full) |

## Quick start

```bash
# Phase 1 — fast scans (run all three, takes ~30 sec total)
bash ~/SecurityAudit/skills/macos-inventory/scripts/inventory.sh --baseline
bash ~/SecurityAudit/skills/macos-persistence-audit/scripts/persistence.sh --baseline
bash ~/SecurityAudit/skills/macos-network-snapshot/scripts/network.sh --baseline

# Phase 2 — ClamAV fast scan (~5-15 min, covers high-risk paths)
bash ~/SecurityAudit/skills/malware-scan-report/scripts/scan.sh --fast

# Phase 2 — ClamAV full scan (run overnight, survives logout)
nohup bash ~/SecurityAudit/skills/malware-scan-report/scripts/scan.sh --full \
  > ~/SecurityAudit/scans/nohup.out 2>&1 &
```

Output goes to `~/SecurityAudit/baseline/<timestamp>/` and `~/SecurityAudit/scans/<timestamp>/`.

## Prerequisites

```bash
brew install clamav lynis mas osv-scanner jq
# Update ClamAV signatures before first scan:
/usr/local/opt/clamav/bin/freshclam
```

## ClamAV scan modes

The `scan.sh` script has two modes:

- **`--fast`** (default): Scans `~/Downloads`, `~/Desktop`, `~/Library/Application Scripts`, `~/Library/LaunchAgents`, `/Applications`, `/tmp`. Completes in 5–15 minutes. Catches the most common macOS malware drop sites.

- **`--full`**: Scans `$HOME`, `/Applications`, `/Library/Application Support` recursively. Automatically excludes large cache directories that cause stalls (Teams/Slack browser caches, CoreSpeech ML models, Spotify caches, Xcode DerivedData, node_modules). Can still take 1–4+ hours depending on disk. Use `nohup` so it survives session termination.

## Lessons from the first real run (2026-05-27)

Things that bit us and how they're now fixed:

**ClamAV ran for 15 hours** — the original script scanned `$HOME` without any exclusions, hitting Teams browser cache (millions of locked tiny files) and CoreSpeech ML models (compressed 100+ MB files that hit decompression limits). Fixed: `--fast` mode for routine scans, `--full` now excludes known-bad paths and adds `--max-filesize=150M`.

**pip CVE fix command was wrong for Homebrew Python** — `pip install -U pip` fails with `externally-managed-environment` (PEP 668) when Python is Homebrew-managed. Fixed: `query_cves.py` now detects the pip binary path, identifies Homebrew installs, and suggests `brew upgrade python@3.13` instead.

**ClamAV result: clean** — 0 detections across the full home directory. The only items in `clamav.log` were permission warnings on actively-locked Teams cache files and CoreSpeech models.

## Output structure

```
~/SecurityAudit/
  baseline/
    <timestamp>/
      system.json          # hardware, OS, uptime
      applications.json    # 500+ apps from system_profiler
      brew_formulas.json   # Homebrew formulas
      brew_casks.json      # Homebrew casks
      pip.json             # pip packages per binary
      npm_global.json      # global npm packages
      mas.json             # Mac App Store apps
      cve_findings.json    # OSV.dev results
      cve_findings.md      # human-readable summary
  scans/
    <timestamp>/
      clamav.log           # detections only (empty = clean)
      clamav.err           # engine warnings (benign)
      lynis_report.log     # full Lynis output
      lynis_warnings.txt   # extracted warnings
      lynis_suggestions.txt
  reports/
    macOS_Baseline_Report_<date>.docx
```

## Recurring checks (suggested schedule)

| Cadence | Command |
|---|---|
| Weekly | `brew upgrade && softwareupdate -ia` |
| Monthly | Phase 1 re-snapshot + fast ClamAV scan |
| Quarterly | Full baseline re-run + generate new Word report |

## What's not covered

- **Homebrew formula CVEs** — OSV.dev doesn't index Homebrew. Use `brew audit --installed` for partial coverage.
- **macOS app CVEs** — Not in OSV. Check vendor release notes and `softwareupdate -l`.
- **Runtime behaviour** — ClamAV is signature-based; it won't catch novel zero-days or fileless malware. TaskExplorer and NetiquettE (both installable via brew) cover those angles.
