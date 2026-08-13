# NETMAP

NETMAP is a terminal-based local network topology mapper written in Python.

It discovers hosts on small local lab networks, correlates information from
multiple system sources, and renders the resulting topology directly in the
terminal.

## Features

- Automatic IPv4 interface detection
- Default gateway detection
- Upstream and lab network separation
- Concurrent local host discovery
- Neighbor table correlation
- MAC address information
- Latency measurement
- Reverse hostname resolution
- Observation source tracking
- Persistent host history
- First seen / last seen timestamps
- NEW, MISSING, and RETURNED node detection
- ASCII topology rendering
- JSON output
- Optional history-free mode
- Graceful Ctrl+C handling

## Usage

Run NETMAP:

```bash
netmap
