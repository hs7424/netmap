# NETMAP 2.0 (Hacknet Edition)

NETMAP 2.0 upgrades the local lab topology mapper into an interactive **Hacknet-style 2D NetMap HUD** while keeping `--tree` and `--json` CLI compatibility.

## Features

- **2D Spatial NetMap Graph (Unicode Braille Canvas):** Smooth sub-pixel links radiating from `LOCAL` through detected IPv4 interfaces (`[UPSTREAM]`, `[LAB]`, VPNs) to discovered hosts, gateways, and missing ghost nodes, with animated route pulses.
- **Interactive Node Inspector & Port Probe (`p` / `N`):** Concurrent Hacknet-style TCP port probe (with service & banner grabbing) plus optional deep `nmap -sV` integration.
- **Hacknet Bounce Path (`b`) & Node Tags (`t` / `e`):** Build visual multi-hop bounce chains and tag targets (`TARGET`, `PWNED`, `WATCH`, `SAFE`) with persistent notes in `~/.local/share/netmap/netmap_state.json`.
- **OUI Vendor & OS Fingerprinting:** Identifies hypervisor/NIC vendors (`Oracle VirtualBox`, `QEMU/KVM`, `VMware`, `Raspberry Pi`, etc.) and TTL/port OS hints.
- **Persistent Node Lifecycle:** Tracks `NEW`, `RETURNED`, `PRESENT`, and `MISSING` ghost nodes across scans.
- **Dual Themes (`T`):** Toggle live between `hacknet` (cyan/blue/red) and `yorha` (beige/sand/terracotta).
- **Hacknet Console (`:`):** Type `scan`, `probe [ip]`, `nmap`, `tag <type>`, `note <text>`, `bounce`, `clear`, `theme <hacknet|yorha>`, `quit`.

## Usage

```bash
# Interactive 2D Hacknet NetMap (default in a terminal)
netmap

# Preview with simulated multi-subnet lab topology
netmap --demo

# Also sweep upstream/default /24 interface
netmap --sweep-all

# Start directly in YoRHa palette or auto-watch every 15s
netmap --theme yorha --watch 15

# Classic CLI tree / JSON modes (v1.0 compatible)
netmap --tree --probe
netmap --json
```

## TUI Keybindings

| Key | Action |
| :--- | :--- |
| `Tab` / Arrows / Mouse Click | Select node |
| `p` | Probe common TCP ports & grab banners |
| `N` | Run targeted `nmap -sV` top-100 scan |
| `s` / `S` | Rescan lab subnets / Full sweep (incl. upstream) |
| `t` / `e` | Cycle node tag / Edit custom note |
| `b` / `B` | Add/remove node in Bounce chain / Clear chain |
| `g` / `L` | Toggle missing ghost nodes / Toggle labels |
| `T` | Toggle `hacknet` / `yorha` theme |
| `w` | Toggle 15s auto-watch |
| `+` / `-` / `c` | Zoom in / out / reset view |
| `:` | Open Hacknet command prompt |
| `q` | Quit |
