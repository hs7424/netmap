# ============================================================
# NETMAP
# Version: 0.8
# File: renderer.py
#
# v0.8:
# - Hostname display
# - Latency display
# - Observation source display
# - KNOWN status for route-only nodes
# ============================================================

from config import (
    VERSION,
    RESET,
    GREEN,
    CYAN,
    YELLOW,
    RED,
    DIM,
    BOLD,
)


# ─────────────────────────────────────────────
# STATUS
# ─────────────────────────────────────────────

def get_status_text(status):

    if status == "LOCAL":
        return "● LOCAL", CYAN

    if status == "ONLINE":
        return "● ONLINE", GREEN

    if status == "KNOWN":
        return "◆ KNOWN", YELLOW

    return "● UNKNOWN", RED


# ─────────────────────────────────────────────
# BOX BUILDER
# ─────────────────────────────────────────────

def build_box(
    title,
    subtitle,
    status,
    width=30
):

    lines = []

    lines.append(
        f"{GREEN}┌"
        f"{'─' * width}"
        f"┐{RESET}"
    )

    lines.append(
        f"{GREEN}│{RESET} "
        f"{BOLD}"
        f"{title:<{width - 1}}"
        f"{RESET}"
        f"{GREEN}│{RESET}"
    )

    if subtitle:

        lines.append(
            f"{GREEN}│{RESET} "
            f"{subtitle:<{width - 1}}"
            f"{GREEN}│{RESET}"
        )

    status_text, status_color = (
        get_status_text(status)
    )

    padding = (
        width
        - 1
        - len(status_text)
    )

    lines.append(
        f"{GREEN}│{RESET} "
        f"{status_color}"
        f"{status_text}"
        f"{RESET}"
        f"{' ' * padding}"
        f"{GREEN}│{RESET}"
    )

    lines.append(
        f"{GREEN}└"
        f"{'─' * width}"
        f"┘{RESET}"
    )

    return lines


def print_prefixed_lines(
    lines,
    prefix=""
):

    for line in lines:
        print(
            f"{prefix}{line}"
        )


# ─────────────────────────────────────────────
# HEADER
# ─────────────────────────────────────────────

def draw_header(network):

    width = 62

    print()

    print(
        f"{GREEN}"
        f"{'═' * width}"
        f"{RESET}"
    )

    print(
        f"{BOLD}{GREEN}"
        f"{'N E T M A P':^{width}}"
        f"{RESET}"
    )

    print(
        f"{DIM}"
        f"{'ACTIVE TOPOLOGY VIEW':^{width}}"
        f"{RESET}"
    )

    print(
        f"{GREEN}"
        f"{'═' * width}"
        f"{RESET}"
    )

    print()

    print(
        f"{DIM}NETMAP VERSION:{RESET} "
        f"{GREEN}{VERSION}{RESET}"
    )

    print(
        f"{DIM}DEFAULT DEV:{RESET} "
        f"{network['default_interface']}"
    )

    print(
        f"{DIM}GATEWAY:{RESET} "
        f"{network['gateway']}"
    )

    print()


# ─────────────────────────────────────────────
# LOCAL NODE
# ─────────────────────────────────────────────

def draw_local_node(network):

    box = build_box(
        network["hostname"],
        "",
        "LOCAL"
    )

    print_prefixed_lines(box)

    print()


# ─────────────────────────────────────────────
# REMOTE NODE
# ─────────────────────────────────────────────

def draw_remote_node(
    host,
    prefix
):

    box = build_box(
        host["name"],
        host["ip"],
        host["status"]
    )

    print_prefixed_lines(
        box,
        prefix
    )

    detail_prefix = (
        prefix + "    "
    )

    # HOSTNAME

    if host["hostname"]:

        print(
            f"{detail_prefix}"
            f"{DIM}├─ HOSTNAME:{RESET} "
            f"{host['hostname']}"
        )

    # MAC

    print(
        f"{detail_prefix}"
        f"{DIM}├─ MAC:{RESET} "
        f"{host['mac']}"
    )

    # ALIASES

    if host["aliases"]:

        aliases = ", ".join(
            host["aliases"]
        )

        print(
            f"{detail_prefix}"
            f"{DIM}├─ ALIAS:{RESET} "
            f"{aliases}"
        )

    # LATENCY

    if host["latency_ms"] is not None:

        print(
            f"{detail_prefix}"
            f"{DIM}├─ LATENCY:{RESET} "
            f"{host['latency_ms']:.3f} ms"
        )

    # OBSERVATION SOURCES

    sources = " + ".join(
        host["observed_by"]
    )

    print(
        f"{detail_prefix}"
        f"{DIM}├─ SEEN BY:{RESET} "
        f"{sources}"
    )

    # STATE

    print(
        f"{detail_prefix}"
        f"{DIM}└─ STATE:{RESET} "
        f"{host['neighbor_state']}"
    )


# ─────────────────────────────────────────────
# INTERFACE BRANCH
# ─────────────────────────────────────────────

def draw_interface_branch(
    group,
    default_interface,
    is_last_interface
):

    interface = group["interface"]
    hosts = group["hosts"]

    branch = (
        "└──"
        if is_last_interface
        else "├──"
    )

    continuation = (
        "    "
        if is_last_interface
        else "│   "
    )

    default_marker = (
        " [UPSTREAM]"
        if interface["name"]
        == default_interface
        else " [LAB]"
    )

    print(
        f"{GREEN}{branch}{RESET} "
        f"{BOLD}"
        f"{interface['name']}"
        f"{RESET}"
        f"{YELLOW}"
        f"{default_marker}"
        f"{RESET}"
    )

    print(
        f"{continuation}"
        f"{DIM}ADDR:{RESET} "
        f"{interface['ip']}"
        f"/{interface['prefix']}"
    )

    print(
        f"{continuation}"
        f"{DIM}NET: {RESET} "
        f"{interface['network']}"
    )

    if not hosts:

        print(
            f"{continuation}"
            f"{DIM}"
            f"└── no known neighbors"
            f"{RESET}"
        )

        print()

        return

    print(
        f"{continuation}"
        f"{GREEN}│{RESET}"
    )

    for index, host in enumerate(
        hosts
    ):

        is_last_host = (
            index
            == len(hosts) - 1
        )

        host_branch = (
            "└──"
            if is_last_host
            else "├──"
        )

        print(
            f"{continuation}"
            f"{GREEN}"
            f"{host_branch} NODE"
            f"{RESET}"
        )

        node_prefix = (
            continuation + "    "
        )

        draw_remote_node(
            host,
            node_prefix
        )

        if not is_last_host:

            print(
                f"{continuation}"
                f"{GREEN}│{RESET}"
            )

    print()


# ─────────────────────────────────────────────
# TOPOLOGY
# ─────────────────────────────────────────────

def draw_topology(network):

    draw_local_node(network)

    print(
        f"{GREEN}│{RESET}"
    )

    groups = list(
        network["groups"].values()
    )

    for index, group in enumerate(
        groups
    ):

        is_last = (
            index
            == len(groups) - 1
        )

        draw_interface_branch(
            group,
            network[
                "default_interface"
            ],
            is_last
        )


# ─────────────────────────────────────────────
# FOOTER
# ─────────────────────────────────────────────

def draw_footer(network):

    neighbors = network[
        "neighbors"
    ]

    online = sum(
        1
        for host in neighbors
        if host["status"]
        == "ONLINE"
    )

    known = sum(
        1
        for host in neighbors
        if host["status"]
        == "KNOWN"
    )

    unknown = sum(
        1
        for host in neighbors
        if host["status"]
        == "UNKNOWN"
    )

    discovered_count = sum(
        len(hosts)
        for hosts
        in network[
            "discovered"
        ].values()
    )

    width = 62

    print(
        f"{DIM}"
        f"{'─' * width}"
        f"{RESET}"
    )

    print(
        f" NODES: {len(neighbors)}"
        f"   ONLINE: {online}"
        f"   KNOWN: {known}"
        f"   UNKNOWN: {unknown}"
    )

    print(
        f" ACTIVE RESPONSES: "
        f"{discovered_count}"
    )

    print(
        f"{DIM}"
        f"{'─' * width}"
        f"{RESET}"
    )

    print()


# ─────────────────────────────────────────────
# COMPLETE MAP
# ─────────────────────────────────────────────

def draw_map(network):

    draw_header(network)

    draw_topology(network)

    draw_footer(network)

def draw_json(network):

    import json

    print(
        json.dumps(
            network,
            indent=4
        )
    )
