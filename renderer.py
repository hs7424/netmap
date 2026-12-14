# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: renderer.py
# ============================================================

import json

from config import BOLD, CYAN, DIM, GREEN, MAGENTA, RED, RESET, VERSION, YELLOW


def get_status_text(status):
    """Return display symbol and ANSI color for node status."""
    if status == "LOCAL":
        return "● LOCAL", CYAN
    if status == "ONLINE":
        return "● ONLINE", GREEN
    if status == "KNOWN":
        return "◆ KNOWN", YELLOW
    if status == "MISSING":
        return "◌ MISSING", RED
    return "● UNKNOWN", RED


def get_history_badge(host):
    """Format history state badge when notable."""
    state = host.get("history_state", "PRESENT")
    if state == "NEW":
        return f" {CYAN}[NEW]{RESET}"
    if state == "RETURNED":
        return f" {YELLOW}[RETURNED]{RESET}"
    return ""


def get_tag_badge(host):
    """Format user annotation tag badge."""
    tag = host.get("tag", "NONE")
    if tag == "TARGET":
        return f" {RED}[TARGET]{RESET}"
    if tag == "PWNED":
        return f" {GREEN}[PWNED]{RESET}"
    if tag == "WATCH":
        return f" {YELLOW}[WATCH]{RESET}"
    if tag == "SAFE":
        return f" {CYAN}[SAFE]{RESET}"
    return ""


def build_box(title, subtitle, status, width=32):
    """Build bordered Unicode node summary box."""
    lines = [
        f"{GREEN}┌{'─' * width}┐{RESET}",
        f"{GREEN}│{RESET} {BOLD}{title:<{width - 1}}{RESET}{GREEN}│{RESET}",
    ]
    if subtitle:
        lines.append(f"{GREEN}│{RESET} {subtitle:<{width - 1}}{GREEN}│{RESET}")

    status_text, status_color = get_status_text(status)
    padding = max(0, width - 1 - len(status_text))
    lines.append(
        f"{GREEN}│{RESET} {status_color}{status_text}{RESET}{' ' * padding}{GREEN}│{RESET}"
    )
    lines.append(f"{GREEN}└{'─' * width}┘{RESET}")
    return lines


def print_prefixed_lines(lines, prefix=""):
    for line in lines:
        print(f"{prefix}{line}")


def draw_header(network):
    width = 66
    print()
    print(f"{GREEN}{'═' * width}{RESET}")
    print(f"{BOLD}{GREEN}{'N E T M A P  //  H A C K N E T  T O P O L O G Y':^{width}}{RESET}")
    print(f"{DIM}{'ACTIVE TOPOLOGY TREE VIEW':^{width}}{RESET}")
    print(f"{GREEN}{'═' * width}{RESET}\n")
    print(f"{DIM}NETMAP VERSION:{RESET} {GREEN}{VERSION}{RESET}")
    print(f"{DIM}DEFAULT DEV:{RESET}    {network['default_interface']}")
    print(f"{DIM}GATEWAY:{RESET}        {network['gateway']}\n")


def draw_local_node(network):
    print_prefixed_lines(build_box(network["hostname"], "LOCAL COMMAND NODE", "LOCAL"))
    print()


def draw_remote_node(host, prefix):
    box = build_box(host["name"], host["ip"], host["status"])
    print_prefixed_lines(box, prefix)

    dp = prefix + "    "
    if host.get("hostname"):
        print(f"{dp}{DIM}├─ HOSTNAME:{RESET} {host['hostname']}")
    print(f"{dp}{DIM}├─ MAC:{RESET}      {host['mac']} ({host.get('vendor', 'Unknown')})")
    if host.get("aliases"):
        print(f"{dp}{DIM}├─ ALIAS:{RESET}    {', '.join(host['aliases'])}")
    if host.get("latency_ms") is not None:
        print(f"{dp}{DIM}├─ LATENCY:{RESET}  {host['latency_ms']:.3f} ms")
    if host.get("os_hint") and host["os_hint"] != "Unknown":
        print(f"{dp}{DIM}├─ OS HINT:{RESET}  {host['os_hint']}")
    if host.get("ports"):
        port_str = ", ".join(f"{p['port']}/{p['service']}" for p in host["ports"])
        print(f"{dp}{DIM}├─ PORTS:{RESET}    {CYAN}{port_str}{RESET}")
    if host.get("note"):
        print(f"{dp}{DIM}├─ NOTE:{RESET}     {host['note']}")
    sources = " + ".join(host.get("observed_by", []))
    print(f"{dp}{DIM}├─ SEEN BY:{RESET}  {sources}")
    print(f"{dp}{DIM}└─ STATE:{RESET}    {host['neighbor_state']}")


def draw_interface_branch(group, default_interface, is_last_interface):
    interface = group["interface"]
    hosts = group["hosts"]
    branch = "└──" if is_last_interface else "├──"
    continuation = "    " if is_last_interface else "│   "
    marker = " [UPSTREAM]" if interface["name"] == default_interface else " [LAB]"

    print(f"{GREEN}{branch}{RESET} {BOLD}{interface['name']}{RESET}{YELLOW}{marker}{RESET}")
    print(f"{continuation}{DIM}ADDR:{RESET} {interface['ip']}/{interface['prefix']}")
    print(f"{continuation}{DIM}NET:{RESET}  {interface['network']}")

    if not hosts:
        print(f"{continuation}{DIM}└── no known neighbors{RESET}\n")
        return

    print(f"{continuation}{GREEN}│{RESET}")
    for index, host in enumerate(hosts):
        is_last = index == len(hosts) - 1
        host_branch = "└──" if is_last else "├──"
        badges = get_history_badge(host) + get_tag_badge(host)
        print(f"{continuation}{GREEN}{host_branch} NODE{RESET}{badges}")
        draw_remote_node(host, continuation + "    ")
        if not is_last:
            print(f"{continuation}{GREEN}│{RESET}")
    print()


def draw_topology(network):
    draw_local_node(network)
    print(f"{GREEN}│{RESET}")
    groups = list(network["groups"].values())
    for index, group in enumerate(groups):
        draw_interface_branch(group, network["default_interface"], index == len(groups) - 1)


def draw_missing(network):
    missing = network.get("missing", [])
    if not missing:
        return
    print(f"{YELLOW}┌─ MISSING / OFFLINE FROM LAST RUN ({len(missing)}) ──────────────────────{RESET}")
    for node in missing:
        name = node.get("hostname") or node.get("ip") or node.get("id")
        print(
            f"{YELLOW}│{RESET} {RED}◌{RESET} {name} ({node.get('ip')}) "
            f"[{node.get('interface')}] last seen {node.get('last_seen', '?')}"
        )
    print()


def draw_footer(network):
    neighbors = network["neighbors"]
    online = sum(1 for h in neighbors if h["status"] == "ONLINE")
    known = sum(1 for h in neighbors if h["status"] == "KNOWN")
    unknown = sum(1 for h in neighbors if h["status"] == "UNKNOWN")
    discovered_count = sum(len(hosts) for hosts in network["discovered"].values())

    width = 66
    print(f"{DIM}{'─' * width}{RESET}")
    print(
        f" NODES: {len(neighbors)}   ONLINE: {online}   "
        f"KNOWN: {known}   UNKNOWN: {unknown}   MISSING: {len(network.get('missing', []))}"
    )
    print(f" ACTIVE RESPONSES: {discovered_count}")
    print(f"{DIM}{'─' * width}{RESET}\n")


def draw_map(network):
    draw_header(network)
    draw_topology(network)
    draw_missing(network)
    draw_footer(network)


def draw_json(network):
    print(json.dumps(network, indent=4))
