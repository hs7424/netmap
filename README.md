# NETMAP 2.0 (Hacknet Edition)

Modular Python network topology mapper and interactive **2D terminal HUD** built with zero external Python dependencies. Renders live local interfaces, neighbors, and multi-subnet lab graphs on a Unicode Braille canvas while keeping classic `--tree` and `--json` CLI output for scripting and automation.

![NETMAP 2.0 Interactive 2D Braille NetMap HUD](assets/demo-hacknet.png)

## Features

- **2D Spatial NetMap Graph (Unicode Braille Canvas):** Smooth sub-pixel links radiating from `LOCAL` through detected IPv4 interfaces (`[UPSTREAM]`, `[LAB]`, VPNs) to discovered hosts, gateways, and missing ghost nodes, with animated route pulses.
- **Interactive Node Inspector & Port Probe (`p` / `N`):** Concurrent TCP port probing with plaintext service banner grabbing, plus optional deep `nmap -sV` integration.
- **Bounce Path (`b`) & Node Tags (`t` / `e`):** Build visual multi-hop paths and annotate hosts (`TARGET`, `PWNED`, `WATCH`, `SAFE`) with persistent notes in `~/.local/share/netmap/netmap_state.json`.
- **OUI Vendor & OS Fingerprinting:** Identifies hypervisor/NIC vendors (`Oracle VirtualBox`, `QEMU / KVM`, `VMware`, `Raspberry Pi`, etc., plus system `nmap-mac-prefixes` when present) and TTL/port OS hints.
- **Persistent Node Lifecycle:** Tracks `NEW`, `RETURNED`, `PRESENT`, and `MISSING` ghost nodes across runs.
- **Dual Themes (`T`):** Toggle live between `hacknet` (cyan/blue/red) and `yorha` (beige/sand/terracotta).
- **Command Console (`:`):** Type `scan`, `probe [ip]`, `nmap`, `tag <type>`, `note <text>`, `bounce`, `clear`, `theme <hacknet|yorha>`, `quit`.

## Requirements & Installation

- **Python 3.9+** — **Python standard library only** (zero external `pip` dependencies).
- **Linux** with standard `ip` (`iproute2`) and `ping` utilities for live discovery (`--demo` works anywhere with `curses`).
- **Optional:** `nmap` for deep service probes (`N` key) and extended OUI vendor lookup.

### Option 1 — Run directly (no install required)

```bash
git clone https://github.com/hs7424/netmap.git
cd netmap
python3 main.py --demo
```

### Option 2 — Install the global `netmap` command

```bash
git clone https://github.com/hs7424/netmap.git
cd netmap

# Inside a virtual environment (or use `pipx install .` on Debian/Kali):
python3 -m pip install -e .
netmap --demo
```

## Usage

```bash
# Interactive 2D NetMap (default in a terminal)
netmap

# Preview with a simulated multi-subnet lab topology (safe for demos/screenshots)
netmap --demo

# Also sweep the upstream/default /24 interface
netmap --sweep-all

# Start directly in YoRHa theme with 15s auto-refresh
netmap --theme yorha --watch 15

# Classic CLI tree / structured JSON modes (v1.0 compatible)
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
| `:` | Open command prompt |
| `q` | Quit |

## Testing

The repository includes an automated unit & rendering test suite (`test_netmap.py`) covering OUI/OS detection, persistent node lifecycle, real local TCP banner probing, Unicode Braille layout, mocked `curses` TUI interaction, and CLI `--tree` / `--json` output:

```bash
python3 -m unittest test_netmap.py -v
```

## License

MIT License — see [LICENSE](LICENSE).
