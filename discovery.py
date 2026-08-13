# ============================================================
# NETMAP
# Version: 0.8
# File: discovery.py
#
# v0.8:
# - Ping discovery now records latency
# - Discovery results contain host metadata
# ============================================================

import subprocess
import ipaddress
import re

from concurrent.futures import ThreadPoolExecutor

from config import (
    MAX_DISCOVERY_HOSTS,
    PING_TIMEOUT,
    PING_WORKERS,
    DIM,
    RESET,
)


# ─────────────────────────────────────────────
# DISCOVERY INTERFACE SELECTION
# ─────────────────────────────────────────────

def get_discovery_interfaces(
    interfaces,
    default_interface
):

    discovery_interfaces = []

    for interface in interfaces:

        # Do not actively sweep the upstream interface.
        if interface["name"] == default_interface:
            continue

        try:
            network = ipaddress.ip_network(
                interface["network"],
                strict=False
            )

        except ValueError:
            continue

        # Prevent automatic discovery of huge networks.
        if network.num_addresses > MAX_DISCOVERY_HOSTS:
            continue

        discovery_interfaces.append(interface)

    return discovery_interfaces


# ─────────────────────────────────────────────
# LATENCY PARSER
# ─────────────────────────────────────────────

def extract_latency(output):

    match = re.search(
        r"time[=<]([\d.]+)\s*ms",
        output
    )

    if not match:
        return None

    try:
        return float(match.group(1))

    except ValueError:
        return None


# ─────────────────────────────────────────────
# SINGLE HOST CHECK
# ─────────────────────────────────────────────

def ping_host(ip):

    try:
        result = subprocess.run(
            [
                "ping",
                "-c", "1",
                "-W", str(PING_TIMEOUT),
                str(ip),
            ],
            capture_output=True,
            text=True,
        )

    except FileNotFoundError:

        return {
            "ip": ip,
            "alive": False,
            "latency_ms": None,
        }

    alive = (
        result.returncode == 0
    )

    latency = None

    if alive:
        latency = extract_latency(
            result.stdout
        )

    return {
        "ip": ip,
        "alive": alive,
        "latency_ms": latency,
    }


# ─────────────────────────────────────────────
# ACTIVE INTERFACE DISCOVERY
# ─────────────────────────────────────────────

def discover_interface(interface):

    try:
        network = ipaddress.ip_network(
            interface["network"],
            strict=False
        )

    except ValueError:
        return []

    addresses = []

    for address in network.hosts():

        address_string = str(address)

        # Don't ping ourselves.
        if address_string == interface["ip"]:
            continue

        addresses.append(
            address_string
        )

    alive_hosts = []

    with ThreadPoolExecutor(
        max_workers=PING_WORKERS
    ) as executor:

        results = executor.map(
            ping_host,
            addresses
        )

        for result in results:

            if result["alive"]:
                alive_hosts.append(
                    result
                )

    return alive_hosts


# ─────────────────────────────────────────────
# COMPLETE DISCOVERY
# ─────────────────────────────────────────────

def perform_discovery(
    interfaces,
    default_interface,
    quiet=False
):

    discovery_interfaces = (
        get_discovery_interfaces(
            interfaces,
            default_interface
        )
    )

    discovered = {}

    for interface in discovery_interfaces:

        if not quiet:


            print(
                f"{DIM}[DISCOVERY]{RESET} "
                f"{interface['name']} "
                f"{interface['network']} ..."
            )

        hosts = discover_interface(
            interface
        )

        discovered[
            interface["name"]
        ] = hosts

        if not quiet:

            print(
                f"{DIM}[DISCOVERY]{RESET} "
                f"{len(hosts)} "
                f"host(s) responded"
            )

    if (
            discovery_interfaces
            and not quiet
    ):
        print()

    return discovered
