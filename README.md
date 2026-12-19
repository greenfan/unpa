# UNPA NetHound

A terminal network monitor for Linux and macOS. See which processes are using the network, where they connect, and which names those connections resolve to.

The Python monitor is a single file. Linux hosts that need interface and namespace accounting can use the separate [native eBPF monitor](docs/EBPF.md).

## Start

Polling needs no root privileges.

```sh
git clone https://github.com/greenfan/unpa.git
cd unpa
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[process]'
unpa -o
```

`unpa -o` refreshes every second, skips localhost, and groups connections by process. Press `g` for individual connections, `?` for help, and `Q` to quit. `unpa` with no flags also hides LAN-to-LAN traffic and shows known hostnames.

## Modes

| Mode | Command | Result |
| --- | --- | --- |
| Polling | `unpa -o` | Open sockets and estimated packet counts. |
| Privileged polling | `sudo .venv/bin/unpa -o --poll` | Sockets across users, without packet capture. |
| Packet capture | `sudo .venv/bin/unpa -o` | Observed packet counts and a DNS panel. Linux uses raw sockets. macOS uses `tcpdump`. |
| [Native eBPF](docs/EBPF.md) | `sudo build/unpa -a` after `make` | Linux interface and namespace totals, flow history, and JSON. No process or DNS data. |

Polling shares interface counters across active sockets, so several rows can rise together. Capture counts the packets it sees. Root also shows known hostnames and groups matching high-port sockets. Use `-r` or `-m` for those behaviors without root. Reverse lookups stay off unless you pass `-q` or press `q`.

Monitor only systems and traffic you are authorized to observe. Filters and refresh settings are in `unpa --help`.

## Keys

| Key | Action |
| --- | --- |
| `?` | Help |
| `Q` | Quit |
| `q` | Toggle reverse lookups |
| `g` | Group by process, or show each connection |
| `x` | Fit the dashboard, or scroll the full report |
| `d` | Open or close the DNS view |
| `-` | Expand or collapse the DNS list |
| `r` | Show or hide reverse DNS entries |
| `j` / `k` | Select an older or newer DNS reply |
| `p` | Hold or resume the DNS view |

DNS keys apply during packet capture. Moving through replies holds the visible list. Collection continues.

## Names

Capture reads DNS replies on UDP port 53 and records IPv4 answers. On macOS, capture also reads visible server names from TLS ClientHello messages on TCP port 443. Those names can appear when a browser uses DNS over HTTPS. They come from the handshake, not from decrypted DNS.

UNPA does not read DNS over TCP, IPv6 answers, QUIC handshakes, or names hidden by Encrypted ClientHello. The DNS view keeps the latest 20 replies. `+2` means two more IPv4 answers. `—` means no IPv4 answer was recorded.

## Screenshots

<p align="center">
  <img src="./_screenshot00.png" alt="Privileged UNPA view with DNS replies and process groups" width="31%" />
  <img src="./_screenshot01.png" alt="Privileged UNPA view with live rates and connection rows" width="31%" />
  <img src="./_screenshot02.png" alt="Unprivileged UNPA view with estimated packet counts" width="31%" />
</p>

<p align="center"><em>Earlier capture and polling views. Privileged capture is on the left and center; polling is on the right.</em></p>

## Development

```sh
python3 -m unittest discover -s tests
```

The tests use synthetic records. Linux build checks and accounting limits are in the [eBPF guide](docs/EBPF.md).
