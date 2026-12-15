# UNPA NetHound

A terminal network monitor for Linux and macOS. See which processes are using bandwidth, where they connect, and how traffic changes over time.

UNPA started as a way to check throughput on a VyOS firewall. The Python monitor lives in [one file](unpa.py). For interface and namespace accounting on Linux, there’s a separate [native eBPF monitor](docs/EBPF.md).

## Quick start

Start with the Python monitor. Polling uses `psutil` and needs no root privileges.

```sh
git clone https://github.com/greenfan/unpa.git
cd unpa
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[process]'
unpa -o
```

`unpa -o` groups connections by process, skips localhost traffic and refreshes every second. Press **g** to inspect individual connections, **?** for help and **Q** to quit. Run `unpa` without flags to also filter LAN-to-LAN traffic and show known hostnames.

## Choose a data source

| Mode | Run from the checkout | What you get |
| --- | --- | --- |
| Polling | `unpa -o` | Open sockets and estimated packet counts per connection. |
| Privileged polling | `sudo .venv/bin/unpa -o --poll` | Sockets across users, without packet capture. |
| Packet capture | `sudo .venv/bin/unpa -o` | Observed packet counts and a DNS panel. Uses raw sockets on Linux and `tcpdump` on macOS. |
| [Native eBPF](docs/EBPF.md) | `sudo build/unpa -a` after `make` on Linux | Interface and namespace totals, flow history and JSON output. No process or DNS data. |

Polling distributes changes in interface counters across active sockets. Several rows can rise together even if only one connection is busy. Process names depend on what the OS exposes while a socket is open.

Running the Python monitor as root enables hostname display and groups matching high-port sockets, even with `-o`. Use `-r` for known names or `-m` for grouping when running without root. Reverse lookups are off by default.

Only monitor systems and traffic you’re authorized to observe. See `unpa --help` for filters and refresh settings.

## Keyboard guide · Python

- **?** Show or dismiss help. **Q** Quit.
- **q** Toggle reverse lookups. `-q` enables them at startup. Lookups can send requests to DNS and WHOIS servers.
- **g** Switch between process groups and individual connections.
- **x** Switch between a fitted dashboard and scrolling reports.

During packet capture:

- **-** Expand or collapse the dashboard DNS list. `-d N` sets the compact row count; `-d 0` hides it.
- **d** Open or close the DNS view. **r** Show or hide reverse DNS entries.
- **j / k** Select older / newer replies. Moving freezes the visible list, not collection.
- **p** Hold or resume the DNS view. Returning to the dashboard also resumes it.

### Where names come from

The Python monitor checks `/etc/hosts` before using names learned from traffic. Capture reads DNS replies on UDP port 53. It records IPv4 answers, not IPv6 answers or DNS over TCP.

On macOS, capture also reads visible server names from TLS ClientHello messages on TCP port 443. These names can appear even when a browser uses DNS over HTTPS. They come from the TLS handshake, not a decrypted DNS reply. UNPA does not inspect QUIC handshakes or recover names hidden by Encrypted ClientHello.

The DNS view keeps the latest 20 entries before filtering. `+2` means two more IPv4 answers were recorded. `—` means no IPv4 answer was recorded, not that the lookup failed.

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
