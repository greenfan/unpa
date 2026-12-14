# UNPA NetHound

**A terminal network monitor for Linux and macOS.** See traffic rates, group connections by process, and read recent DNS replies without leaving the terminal.

UNPA started as a way to check throughput on a VyOS firewall. Today the repository contains two independent programs: a single-file Python monitor and a [native Linux eBPF flow monitor](docs/EBPF.md). The Python program does not load eBPF.

## Try the interface in 30 seconds

```sh
git clone https://github.com/greenfan/unpa.git
cd unpa
python3 unpa.py --demo
```

The demo uses synthetic `.test` names and documentation addresses. It needs no network access, elevated privileges, or third-party packages. Use an interactive terminal; redirected demo output produces one snapshot.

Press **d** to open DNS, **j** to hold the list and select an older reply, then **p** to resume. Press **d** again to return to traffic. Try **g** to switch grouping and **?** for help.

## Choose a data source

- **Python · polling** — Default when run without root, or opt-in under `sudo` with `--poll`. `psutil` supplies socket information and interface counters. Per-connection packet counts are estimates, not measured packet totals. No DNS reply panel.
- **Python · capture** — When run with elevated privileges (without `--poll`), Python uses Linux raw sockets or macOS `tcpdump`. This is the edition with the DNS panel. Process attribution depends on OS visibility and timing.
- **[Native · Linux eBPF](docs/EBPF.md)** — A separate C executable for per-interface and namespace accounting, flow history and JSON output. It does not provide DNS or process attribution. Build it separately; it isn't part of the Python wheel.

Only monitor systems and traffic you're authorized to observe. Prefer polling when you don't need packet data.

### macOS and `sudo` notes

- **Capture vs. polling under `sudo`** — `sudo unpa -o` runs `tcpdump`/BPF capture (terminal prompts for your password as usual). Pass `--poll` (`sudo unpa -o --poll`) to stay on `psutil` socket polling without spawning `tcpdump`.
- **Cross-user visibility** — Root polling lists sockets across all users with real process names (such as system daemons); any socket without a visible owning process is labeled `(other user)`.
- **Why polling counts bump together** — `psutil` exposes interface-level counters rather than per-socket packet totals, so polling spreads interface packet deltas across active sockets using heuristic weights. Use `sudo` capture (without `--poll`) for real per-connection counts.
- **eBPF on macOS** — eBPF is Linux-only. On macOS, BPF capture via `tcpdump` (the default `sudo` path) is the platform equivalent.

## Install the Python edition from this checkout

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install '.[process]'
unpa -o
```

`-o` alone refreshes every second, excludes local-only traffic and groups by process without reverse lookups. Running with no arguments also enables LAN filtering and hostname resolution. Resolution can generate outbound requests. For a specific refresh interval, use `unpa -t 2 -g`. See `unpa --help` for all filters and defaults.

## Keyboard guide · Python

- **?** Show or dismiss help. **q** Quit.
- **g** Switch between process groups and individual connections.
- **x** Switch between a fitted dashboard and scrolling reports.
- **–** (minus key) Expand or collapse the dashboard DNS list. `-d N` sets the compact row count; `-d 0` hides it.
- **d** Open or close the dedicated DNS view. **r** Include or hide reverse names.
- **j / k** Select older / newer replies. Moving freezes the visible list, not collection.
- **p** Hold or resume the DNS view. Returning to the dashboard also resumes it.

### Reading DNS replies

The dashboard puts DNS beside traffic on wide screens and underneath on smaller ones. The DNS view shows the selected name and additional answers below the list.

`+2` means two more IPv4 answers were recorded. `—` means no IPv4 answer was recorded, **not** that the domain failed to resolve. This view covers the latest 20 recorded replies, before reverse-name filtering. It reads classic UDP DNS on port 53, not encrypted DNS, DNS over TCP, or IPv6 answer records. It isn't a complete DNS audit log.

## Development

```sh
python3 -m unittest discover -s tests
```

Python UI tests use synthetic records. See the [native guide](docs/EBPF.md) for Linux build checks and accounting limits.

## Earlier Python interface

<p align="center">
  <img src="./_screenshot00.png" alt="UNPA privileged monitor showing live DNS queries and per-process traffic" width="31%" />
  <img src="./_screenshot01.png" alt="UNPA privileged monitor showing live summary stats and traffic table" width="31%" />
  <img src="./_screenshot02.png" alt="UNPA unprivileged monitor showing estimated packet counts by connection" width="31%" />
</p>

<p align="center"><em>Privileged capture on the left and center; unprivileged fallback on the right.</em></p>
