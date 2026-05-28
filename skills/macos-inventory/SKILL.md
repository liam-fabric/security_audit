---
name: macos-inventory
description: Captures a complete software inventory of a macOS laptop — installed Applications, Homebrew formulas and casks, pip packages, npm globals, Mac App Store apps, and OS/build info — and writes structured JSON snapshots into the user's SecurityAudit folder. Use this skill whenever the user asks to inventory their Mac, snapshot installed software, list what's installed, build a baseline of apps, capture a software manifest, or prepare data for a CVE lookup. Trigger even if the user phrases it casually ("what do I have installed", "take stock of my apps", "fresh snapshot of my machine") — this is the data-gathering step that feeds every downstream security check, so under-triggering wastes the rest of the audit pipeline. Do NOT trigger for ad-hoc one-off questions like "is Chrome installed" — those Claude can answer directly.
---

# macos-inventory

Capture a complete, machine-readable inventory of installed software on a macOS laptop and write it as JSON into `~/SecurityAudit/`. This is the **upstream skill** in the Laptop Security Audit project: every other audit skill (cve-lookup, persistence-audit, etc.) consumes the snapshots produced here.

## Why this exists

Cowork's shell runs in a Linux sandbox, not on the user's Mac, so the skill can't introspect the laptop directly. Instead it deposits a script into the user's mounted audit folder, asks them to run it, then parses the resulting JSON. The split is deliberate: the script is deterministic and the parsing/analysis is what Claude is actually good at.

## How to invoke

1. **Confirm `~/SecurityAudit/` is mounted.** Read its path from the conversation context (it's mounted via Cowork) or check for `~/SecurityAudit/snapshots/`. If not mounted, ask the user to mount it before continuing — the script has nowhere to write otherwise.

2. **Pick a mode.** Two modes:
   - `--baseline` → writes to `~/SecurityAudit/baseline/<timestamp>/`. Use this for the first-ever capture or when the user wants to reset their "known good" snapshot.
   - `--snapshot` (default) → writes to `~/SecurityAudit/snapshots/<timestamp>/`. Use for routine re-runs that get diffed against the baseline.

   If unsure, ask: "Is this the first capture (baseline) or a routine re-run (snapshot)?"

3. **Deploy the script — one shell call.** The skill bundles a `scripts/deploy.sh` helper that does the cp + chmod + verification atomically. Run:

   ```bash
   bash <SKILL-DIR>/scripts/deploy.sh <AUDIT-DIR>
   ```

   Substitute `<SKILL-DIR>` with the directory containing this SKILL.md, and `<AUDIT-DIR>` with the user's mounted audit folder (typically the Cowork-mounted `~/SecurityAudit/` path). On success it prints `DEPLOYED: ...` and exits 0. On any failure it exits non-zero with an error explaining what went wrong.

   **Trust the exit code.** If deploy.sh exits 0, the file is in place — don't second-guess it. If it exits non-zero, do NOT tell the user the script is ready; surface the error and stop. The point of bundling this into a script is that you don't have to remember a multi-step recipe.

4. **Tell the user the exact command.** Give them a copy-pasteable one-liner that uses the `~/SecurityAudit/` path (their Mac's home path), NOT any `/sessions/...` sandbox path:
   ```bash
   bash ~/SecurityAudit/inventory.sh --baseline   # or --snapshot
   ```
   Explain it takes 30-90 seconds depending on how many apps they have.

5. **Wait for them to confirm it's done.** Don't try to run the inventory script yourself from the Cowork shell — `system_profiler`, `brew`, etc. don't exist in the Linux sandbox.

6. **Parse and summarize.** Run `scripts/summarize.py <path-to-output-dir>` to get a structured summary. Present the summary in chat; offer to hand it to cve-lookup next.

### What NOT to do

- **Don't create supplementary documentation files** (README.md, USER_INSTRUCTIONS.md, SETUP_COMPLETE.txt, NEXT_STEPS.txt, etc.) in the audit folder or outputs directory. The chat reply IS the user-facing artifact; written docs duplicate it, add clutter, and signal busywork. The audit folder should contain `inventory.sh` plus whatever the script itself emits.
- **Don't narrate the deploy without doing it.** Saying "✓ inventory.sh deployed" in chat without running the `cp` is the single most common failure mode for this skill. Always run the actual command and the `ls` check above.
- **Don't deploy `summarize.py` to the user's audit folder.** It stays in the skill directory and runs from the Cowork sandbox.

## What the script captures

The script (`scripts/inventory.sh`) writes one JSON file per source plus a `manifest.json` index:

| File | Source command | Notes |
|------|---------------|-------|
| `manifest.json` | — | Timestamp, hostname, macOS version, tool versions, command-line args |
| `system.json` | `sw_vers`, `uname`, `system_profiler SPHardwareDataType` | OS, build, hardware |
| `applications.json` | `system_profiler SPApplicationsDataType -json` | Every `.app` macOS knows about, including signing/last-modified info |
| `brew_formulas.json` | `brew list --formula --versions` | CLI tools installed via Homebrew |
| `brew_casks.json` | `brew list --cask --versions` | GUI apps installed via Homebrew |
| `pip.json` | `pip3 list --format=json` + `pip list --format=json` if distinct | Python packages |
| `npm_global.json` | `npm list -g --depth=0 --json` | Global Node packages |
| `mas.json` | `mas list` | Mac App Store installs (requires `mas` from Homebrew) |
| `inventory.log` | tee'd from stderr | Per-step status, errors, skipped sources |

Missing sources (e.g., user doesn't have `mas` installed) are recorded as `{"error": "..."}` rather than crashing the run. The script is idempotent and exit-code 0 on partial success — `manifest.json` is the source of truth for what actually succeeded.

## Summarize behavior

`scripts/summarize.py <dir>` prints a concise human-readable summary:
- Total app counts per source
- macOS version and uptime since last reboot (if available)
- Anything that looks immediately interesting: very old apps (last-modified > 2 years), un-signed apps, apps installed in `~` rather than `/Applications`
- The path to each underlying JSON file so Claude can read deeper as needed

**Don't just paste `summarize.py` output into chat.** The counts and the "interesting" lists are starting material — actually go look at the underlying JSON files and add analyst-level synthesis on top:

1. **Cross-source contradictions.** Compare across files. If `brew_formulas.json` lists a binary (say `mas`) but the corresponding capture (`mas.json`) is an error stub, that's a PATH/detection bug worth surfacing — the tool is installed but the script didn't pick it up. The user wants to know.
2. **Signing anomalies worth a `codesign` check.** Apps where `signed_by` looks legitimate (e.g. "Apple Inc.") but the install path is unusual (under `/Users/`, in a non-standard `~/Applications`, etc.) deserve a manual codesign verification suggestion. Spoofed signing metadata is a real adware vector.
3. **Stale, unsigned, or oddly-pathed apps.** `summarize.py` flags these as categories — name the specific apps in your reply, don't just say "1 unsigned app".
4. **Quick wins list.** End the chat reply with a short, concrete "Quick wins" section: 2-5 actionable items the user can do in the next hour (remove an app, run a codesign check, update a package, fix a detection bug). This is what makes the inventory useful instead of a wall of numbers.

If the user wants raw data instead of a summary, `Read` the JSON files directly.

## Failure modes to watch for

- **No Homebrew.** Skip brew_formulas and brew_casks; that's fine, the manifest records the absence.
- **`mas` not installed.** mas.json will be missing/empty. Suggest `brew install mas` once.
- **Multiple Python environments.** `pip3` and `pip` may both exist and point to different installs. The script captures both if they're distinct.
- **Permissions.** `system_profiler` shouldn't need sudo for `SPApplicationsDataType`. If it errors, the script logs and continues.

## When to hand off

After summarizing, the natural next steps are:
- **cve-lookup** — feed the inventory JSON to the CVE checker
- **macos-persistence-audit** — orthogonal but typically run in the same session
- **xlsx** — turn the inventory into a sortable sheet for the user

Offer one of these as the next move; don't auto-trigger.
