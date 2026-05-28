---
name: macos-network-snapshot
description: Captures a point-in-time view of the macOS network stack — open ports (lsof), active sockets (netstat), DNS resolver config, packet-filter rules, interface state — and writes JSON to ~/SecurityAudit/ for diffing and review. Use this skill when the user asks about open ports, what's listening on their Mac, unusual outbound connections, processes phoning home, DNS hijacking, firewall rules, network exfiltration risk, or anything connecting to the internet that they didn't expect. Trigger on casual phrasings like "what's talking to the internet", "any weird network connections", "is something phoning home", "check my network". Do NOT trigger for general bandwidth or speed-test questions, or for routing/VPN configuration questions unrelated to security.
---

# macos-network-snapshot

Capture the macOS network state in JSON so unexpected listeners, outbound connections, and resolver changes can be diffed against a baseline.

## Why this exists

Network state is high-signal for exfiltration and command-and-control activity. A point-in-time snapshot won't catch occasional callbacks, but it catches persistent listeners and routinely-active outbound connections. Combined with diffing against a baseline, anything *new* connecting since the baseline is the actionable signal.

## How to invoke

1. **Confirm `~/SecurityAudit/` is mounted.** Required.

2. **Pick a mode.** `--baseline` or `--snapshot` (default if baseline exists).

3. **Deploy the script — one shell call:**

   ```bash
   bash <SKILL-DIR>/scripts/deploy.sh <AUDIT-DIR>
   ```

   On success it prints `DEPLOYED: ...` and exits 0. Trust the exit code.

4. **Tell the user the exact command** (using their Mac's `~/SecurityAudit/` path):

   ```bash
   bash ~/SecurityAudit/network.sh --baseline   # or --snapshot
   ```

   Takes 3-10 seconds. Some sources (pfctl rules) require sudo; the script tries without and records the failure as data rather than crashing.

5. **Wait for confirmation, then parse and report.** Run `scripts/summarize.py <output-dir>`. For diff against baseline: `scripts/summarize.py <baseline> <snapshot> --diff`.

## What the script captures

Single output file: `network.json` plus `manifest.json` and `network.log`.

| Section | Source | What it tells you |
|---------|--------|-------------------|
| `listeners` | `lsof -iTCP -sTCP:LISTEN -nP` | TCP ports your Mac is accepting connections on |
| `udp_open` | `lsof -iUDP -nP` | UDP sockets open |
| `tcp_established` | `lsof -iTCP -sTCP:ESTABLISHED -nP` | Active outbound (and inbound) connections |
| `netstat_tcp` | `netstat -an -p tcp` | Lower-level TCP table |
| `netstat_udp` | `netstat -an -p udp` | Lower-level UDP table |
| `dns_resolvers` | `scutil --dns` | Resolver config (DNS hijacking surface) |
| `interfaces` | `ifconfig -a` | NICs, IP assignments, status |
| `pfctl_rules` | `sudo -n pfctl -s rules` (if available) | Packet filter ruleset. Empty result is normal. |
| `routing` | `netstat -nr -f inet` | IPv4 routing table |
| `arp` | `arp -an` | ARP cache (man-in-the-middle / local network sus) |

Each `lsof` entry is parsed into `{process, pid, user, type, name, state}` so it's easy to diff and filter.

## Synthesis guidance

After running summarize.py, the chat reply should focus on:

1. **Listeners bound to non-loopback interfaces.** A process listening on `0.0.0.0:<port>` accepts connections from anywhere on the network. Identify each one — there should be a small known set (e.g., AirPlay, Spotify Connect, Screen Sharing if enabled). Anything unfamiliar is investigate-worthy.
2. **Established connections to unfamiliar IPs.** Reverse-resolve unfamiliar remote IPs (the script does this where it can; you may need to look up cloud provider ASNs). Note: cloud-hosted services means most legit traffic resolves to AWS/GCP/Azure, so this is more signal than smoking gun.
3. **DNS resolvers other than your router or known providers.** Public resolvers like `1.1.1.1`, `8.8.8.8`, or your ISP are fine. Random resolvers or VPN-pushed resolvers you didn't expect are flags.
4. **pf rules.** Empty is normal on consumer Macs. Custom rules merit review.

End the reply with a Quick Wins list — specific processes to investigate or services to disable.

## Diff mode

`--diff` highlights:
- **New listeners** since baseline (highest signal — a new port opened, probably ought to know about it)
- **New persistent outbound connections** (some noise from ephemeral sessions; focus on repeated remote addresses)
- **DNS resolver changes**
- **pf rule changes**

## What NOT to do

- Don't dump raw `lsof`/`netstat` output into chat — it's hundreds of lines on a normal Mac. Summarize.
- Don't narrate the deploy without running deploy.sh.
- Don't create supplementary docs in the audit folder.

## Handoff

- **macos-persistence-audit** — pairs naturally; persistent listeners often correlate with launch agents.
- **malware-scan-report** — if a listener looks suspect, check it against KnockKnock / VirusTotal.
