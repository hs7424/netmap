# ============================================================
# NETMAP
# Version: 0.8
# File: network.py
#
# v0.8:
# - Hostname resolution
# - Latency metadata
# - Observation/evidence tracking
# ============================================================

import json
import socket
import subprocess
import ipaddress

from discovery import perform_discovery


# ─────────────────────────────────────────────
# COMMAND HELPER
# ─────────────────────────────────────────────

def run_command(command):

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=True
        )

        return result.stdout.strip()

    except (
        subprocess.CalledProcessError,
        FileNotFoundError
    ):
        return ""


# ─────────────────────────────────────────────
# DEFAULT ROUTE
# ─────────────────────────────────────────────

def get_default_route():

    output = run_command(
        ["ip", "-j", "route", "show", "default"]
    )

    if not output:
        return "UNKNOWN", "UNKNOWN"

    try:
        routes = json.loads(output)

    except json.JSONDecodeError:
        return "UNKNOWN", "UNKNOWN"

    if not routes:
        return "UNKNOWN", "UNKNOWN"

    route = routes[0]

    return (
        route.get("gateway", "UNKNOWN"),
        route.get("dev", "UNKNOWN"),
    )


# ─────────────────────────────────────────────
# INTERFACES
# ─────────────────────────────────────────────

def get_interfaces():

    output = run_command(
        ["ip", "-j", "-4", "addr", "show"]
    )

    if not output:
        return []

    try:
        raw_interfaces = json.loads(output)

    except json.JSONDecodeError:
        return []

    interfaces = []

    for entry in raw_interfaces:

        name = entry.get(
            "ifname",
            "UNKNOWN"
        )

        if name == "lo":
            continue

        for address in entry.get(
            "addr_info",
            []
        ):

            if address.get("family") != "inet":
                continue

            ip = address.get("local")
            prefix = address.get("prefixlen")

            if ip is None or prefix is None:
                continue

            try:
                network = ipaddress.ip_network(
                    f"{ip}/{prefix}",
                    strict=False
                )

            except ValueError:
                continue

            interfaces.append(
                {
                    "name": name,
                    "ip": ip,
                    "prefix": prefix,
                    "network": str(network),
                }
            )

    interfaces.sort(
        key=lambda interface:
            interface["name"]
    )

    return interfaces


# ─────────────────────────────────────────────
# NEIGHBOR STATE
# ─────────────────────────────────────────────

def interpret_neighbor_state(state):

    online_states = {
        "REACHABLE",
        "STALE",
        "DELAY",
        "PROBE",
        "PERMANENT",
        "NOARP",
    }

    if state.upper() in online_states:
        return "ONLINE"

    return "UNKNOWN"


# ─────────────────────────────────────────────
# RAW NEIGHBORS
# ─────────────────────────────────────────────

def get_neighbors():

    output = run_command(
        [
            "ip",
            "-j",
            "-4",
            "neigh",
            "show",
        ]
    )

    if not output:
        return []

    try:
        entries = json.loads(output)

    except json.JSONDecodeError:
        return []

    neighbors = []

    for entry in entries:

        ip = entry.get("dst")

        if not ip:
            continue

        try:
            address = ipaddress.ip_address(ip)

        except ValueError:
            continue

        if address.version != 4:
            continue

        interface = entry.get(
            "dev",
            "UNKNOWN"
        )

        mac = entry.get(
            "lladdr",
            "UNKNOWN"
        )

        state_data = entry.get(
            "state",
            []
        )

        if isinstance(state_data, list):

            state = (
                state_data[0]
                if state_data
                else "UNKNOWN"
            )

        else:
            state = str(state_data)

        neighbors.append(
            {
                "name": "",
                "hostname": None,
                "ip": ip,
                "aliases": [],
                "mac": mac,
                "interface": interface,
                "neighbor_state": state,
                "status":
                    interpret_neighbor_state(state),

                # v0.8 intelligence
                "latency_ms": None,
                "observed_by": [
                    "NEIGHBOR"
                ],
            }
        )

    return neighbors


# ─────────────────────────────────────────────
# FILTER DISCOVERY NOISE
# ─────────────────────────────────────────────

def filter_neighbors(
    neighbors,
    discovered
):

    usable = []

    rejected_states = {
        "FAILED",
        "INCOMPLETE",
    }

    for neighbor in neighbors:

        state = neighbor[
            "neighbor_state"
        ].upper()

        if state in rejected_states:
            continue

        if neighbor["mac"] == "UNKNOWN":
            continue

        interface = neighbor[
            "interface"
        ]

        if interface in discovered:

            discovered_ips = {
                host["ip"]
                for host
                in discovered[interface]
            }

            if (
                neighbor["ip"]
                not in discovered_ips
                and neighbor["status"]
                != "ONLINE"
            ):
                continue

        usable.append(neighbor)

    return usable


# ─────────────────────────────────────────────
# MERGE ACTIVE DISCOVERY
# ─────────────────────────────────────────────

def merge_discovery(
    neighbors,
    discovered
):

    for interface, hosts in discovered.items():

        for discovered_host in hosts:

            ip = discovered_host["ip"]

            matching_neighbor = None

            for neighbor in neighbors:

                if (
                    neighbor["ip"] == ip
                    and neighbor["interface"]
                    == interface
                ):
                    matching_neighbor = neighbor
                    break

            if matching_neighbor:

                matching_neighbor[
                    "latency_ms"
                ] = discovered_host[
                    "latency_ms"
                ]

                if (
                    "PING"
                    not in matching_neighbor[
                        "observed_by"
                    ]
                ):
                    matching_neighbor[
                        "observed_by"
                    ].append(
                        "PING"
                    )

            else:

                # A ping response is positive evidence
                # even if the neighbor cache does not
                # contain a usable MAC entry.
                neighbors.append(
                    {
                        "name": "",
                        "hostname": None,
                        "ip": ip,
                        "aliases": [],
                        "mac": "UNRESOLVED",
                        "interface": interface,
                        "neighbor_state":
                            "PING",
                        "status": "ONLINE",
                        "latency_ms":
                            discovered_host[
                                "latency_ms"
                            ],
                        "observed_by": [
                            "PING"
                        ],
                    }
                )

    return neighbors


# ─────────────────────────────────────────────
# GATEWAY
# ─────────────────────────────────────────────

def ensure_gateway(
    neighbors,
    gateway,
    default_interface
):

    if gateway == "UNKNOWN":
        return neighbors

    for neighbor in neighbors:

        if neighbor["ip"] == gateway:

            neighbor["name"] = "GATEWAY"

            if (
                "ROUTE"
                not in neighbor["observed_by"]
            ):
                neighbor[
                    "observed_by"
                ].append("ROUTE")

            return neighbors

    neighbors.append(
        {
            "name": "GATEWAY",
            "hostname": None,
            "ip": gateway,
            "aliases": [],
            "mac": "UNRESOLVED",
            "interface":
                default_interface,
            "neighbor_state": "ROUTE",

            # Route configuration alone does not
            # prove a successful live response.
            "status": "KNOWN",

            "latency_ms": None,
            "observed_by": [
                "ROUTE"
            ],
        }
    )

    return neighbors


# ─────────────────────────────────────────────
# DEDUPLICATION
# ─────────────────────────────────────────────

def deduplicate_neighbors(neighbors):

    grouped = {}

    for neighbor in neighbors:

        mac = neighbor["mac"]

        if mac not in {
            "UNKNOWN",
            "UNRESOLVED",
        }:

            key = (
                neighbor["interface"],
                mac,
            )

        else:

            key = (
                neighbor["interface"],
                neighbor["ip"],
            )

        if key not in grouped:

            grouped[key] = (
                neighbor.copy()
            )

        else:

            existing = grouped[key]

            if (
                neighbor["ip"]
                != existing["ip"]
                and neighbor["ip"]
                not in existing["aliases"]
            ):
                existing[
                    "aliases"
                ].append(
                    neighbor["ip"]
                )

            for source in neighbor[
                "observed_by"
            ]:

                if (
                    source
                    not in existing[
                        "observed_by"
                    ]
                ):
                    existing[
                        "observed_by"
                    ].append(
                        source
                    )

            if (
                existing["latency_ms"]
                is None
                and neighbor["latency_ms"]
                is not None
            ):
                existing[
                    "latency_ms"
                ] = neighbor[
                    "latency_ms"
                ]

    return list(
        grouped.values()
    )


# ─────────────────────────────────────────────
# HOSTNAME RESOLUTION
# ─────────────────────────────────────────────

def resolve_hostname(ip):

    try:
        hostname, _, _ = (
            socket.gethostbyaddr(ip)
        )

        return hostname

    except (
        socket.herror,
        socket.gaierror,
        OSError
    ):
        return None


def resolve_hostnames(neighbors):

    for host in neighbors:

        host["hostname"] = (
            resolve_hostname(
                host["ip"]
            )
        )


# ─────────────────────────────────────────────
# SORTING
# ─────────────────────────────────────────────

def host_sort_key(host):

    try:
        return int(
            ipaddress.ip_address(
                host["ip"]
            )
        )

    except ValueError:
        return 0


# ─────────────────────────────────────────────
# HOST NAMES
# ─────────────────────────────────────────────

def assign_host_names(
    neighbors,
    gateway
):

    neighbors.sort(
        key=host_sort_key
    )

    host_number = 1

    for host in neighbors:

        if (
            host["ip"] == gateway
            or gateway
            in host["aliases"]
        ):

            host["name"] = "GATEWAY"

        else:

            host["name"] = (
                f"HOST-"
                f"{host_number:02d}"
            )

            host_number += 1


# ─────────────────────────────────────────────
# GROUPING
# ─────────────────────────────────────────────

def group_hosts_by_interface(
    interfaces,
    neighbors
):

    groups = {}

    for interface in interfaces:

        groups[
            interface["name"]
        ] = {
            "interface": interface,
            "hosts": [],
        }

    for host in neighbors:

        interface_name = (
            host["interface"]
        )

        if interface_name in groups:

            groups[
                interface_name
            ]["hosts"].append(
                host
            )

    for group in groups.values():

        group["hosts"].sort(
            key=host_sort_key
        )

    return groups


# ─────────────────────────────────────────────
# BUILD COMPLETE NETWORK MODEL
# ─────────────────────────────────────────────

def build_network(
        quiet=False
):

    gateway, default_interface = (
        get_default_route()
    )

    interfaces = get_interfaces()

    discovered = perform_discovery(
        interfaces,
        default_interface,
        quiet=quiet
    )

    neighbors = get_neighbors()

    neighbors = filter_neighbors(
        neighbors,
        discovered
    )

    neighbors = merge_discovery(
        neighbors,
        discovered
    )

    neighbors = ensure_gateway(
        neighbors,
        gateway,
        default_interface
    )

    neighbors = deduplicate_neighbors(
        neighbors
    )

    resolve_hostnames(
        neighbors
    )

    assign_host_names(
        neighbors,
        gateway
    )

    groups = group_hosts_by_interface(
        interfaces,
        neighbors
    )

    return {
        "hostname":
            socket.gethostname().upper(),

        "gateway":
            gateway,

        "default_interface":
            default_interface,

        "interfaces":
            interfaces,

        "neighbors":
            neighbors,

        "groups":
            groups,

        "discovered":
            discovered,
    }
