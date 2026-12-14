# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: network.py
# ============================================================

import ipaddress
import json
import socket
import subprocess

from config import BUILTIN_OUI_VENDORS, NMAP_MAC_PREFIXES_PATHS
from discovery import perform_discovery, probe_host
from history import get_node_id

_OUI_CACHE = None


def run_command(command):
    """Run a system command and return stripped stdout, or empty string on failure."""
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        return result.stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return ""


def _load_oui_table():
    """Load OUI vendor prefixes from built-ins and nmap-mac-prefixes if available."""
    global _OUI_CACHE
    if _OUI_CACHE is not None:
        return _OUI_CACHE

    table = dict(BUILTIN_OUI_VENDORS)
    for path in NMAP_MAC_PREFIXES_PATHS:
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 6:
                        raw = parts[0].lower()
                        prefix = f"{raw[0:2]}:{raw[2:4]}:{raw[4:6]}"
                        table.setdefault(prefix, parts[1].strip())
        except OSError:
            pass
        break

    _OUI_CACHE = table
    return _OUI_CACHE


def lookup_vendor(mac):
    """Resolve hardware/hypervisor vendor name from MAC OUI prefix."""
    if not mac or mac in {"UNKNOWN", "UNRESOLVED"}:
        return "Unknown"
    normalized = mac.lower().replace("-", ":")
    parts = normalized.split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix = ":".join(parts[:3])
    return _load_oui_table().get(prefix, "Unknown")


def infer_os_hint(host):
    """Infer coarse OS/device hint from TTL, vendor, and open ports."""
    ports = {p["port"] for p in host.get("ports", [])}
    ttl = host.get("ttl")
    vendor = (host.get("vendor") or "").lower()

    if 3389 in ports or (135 in ports and 445 in ports):
        return "Windows"
    if any(p in ports for p in (512, 513, 514, 1524, 2049)):
        return "Linux / Unix"
    if 22 in ports and 445 not in ports:
        return "Linux / Unix"
    if ttl is not None:
        if ttl <= 64:
            return "Linux / BSD / Embedded"
        if ttl <= 128:
            return "Windows"
        return "Network / BSD / Solaris"
    if "virtualbox" in vendor:
        return "VirtualBox Guest"
    if "vmware" in vendor:
        return "VMware Guest"
    return "Unknown"


def get_default_route():
    """Detect primary default gateway IP and egress interface."""
    output = run_command(["ip", "-j", "route", "show", "default"])
    if not output:
        return "UNKNOWN", "UNKNOWN"

    try:
        routes = json.loads(output)
    except json.JSONDecodeError:
        return "UNKNOWN", "UNKNOWN"

    if not routes:
        return "UNKNOWN", "UNKNOWN"

    route = routes[0]
    return route.get("gateway", "UNKNOWN"), route.get("dev", "UNKNOWN")


def get_interfaces():
    """Return sorted list of non-loopback IPv4 interfaces."""
    output = run_command(["ip", "-j", "-4", "addr", "show"])
    if not output:
        return []

    try:
        raw_interfaces = json.loads(output)
    except json.JSONDecodeError:
        return []

    interfaces = []
    for entry in raw_interfaces:
        name = entry.get("ifname", "UNKNOWN")
        if name == "lo":
            continue

        for address in entry.get("addr_info", []):
            if address.get("family") != "inet":
                continue

            ip = address.get("local")
            prefix = address.get("prefixlen")
            if ip is None or prefix is None:
                continue

            try:
                network = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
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

    interfaces.sort(key=lambda interface: interface["name"])
    return interfaces


def interpret_neighbor_state(state):
    """Map Linux neighbor table state to ONLINE or UNKNOWN."""
    online_states = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP"}
    return "ONLINE" if state.upper() in online_states else "UNKNOWN"


def _empty_host(ip, interface, mac="UNKNOWN", neighbor_state="UNKNOWN", status="UNKNOWN", source="NEIGHBOR"):
    return {
        "name": "",
        "hostname": None,
        "ip": ip,
        "aliases": [],
        "mac": mac,
        "vendor": lookup_vendor(mac),
        "interface": interface,
        "neighbor_state": neighbor_state,
        "status": status,
        "latency_ms": None,
        "ttl": None,
        "observed_by": [source],
        "ports": [],
        "last_probed": None,
        "tag": "NONE",
        "note": "",
        "history_state": "PRESENT",
    }


def get_neighbors():
    """Read IPv4 ARP/neighbor entries from iproute2."""
    output = run_command(["ip", "-j", "-4", "neigh", "show"])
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

        interface = entry.get("dev", "UNKNOWN")
        mac = entry.get("lladdr", "UNKNOWN")
        state_data = entry.get("state", [])
        if isinstance(state_data, list):
            state = state_data[0] if state_data else "UNKNOWN"
        else:
            state = str(state_data)

        neighbors.append(
            _empty_host(
                ip=ip,
                interface=interface,
                mac=mac,
                neighbor_state=state,
                status=interpret_neighbor_state(state),
                source="NEIGHBOR",
            )
        )

    return neighbors


def filter_neighbors(neighbors, discovered):
    """Drop stale failed/incomplete neighbor entries not confirmed by discovery."""
    usable = []
    rejected_states = {"FAILED", "INCOMPLETE"}

    for neighbor in neighbors:
        state = neighbor["neighbor_state"].upper()
        if state in rejected_states or neighbor["mac"] == "UNKNOWN":
            continue

        interface = neighbor["interface"]
        if interface in discovered:
            discovered_ips = {host["ip"] for host in discovered[interface]}
            if neighbor["ip"] not in discovered_ips and neighbor["status"] != "ONLINE":
                continue

        usable.append(neighbor)

    return usable


def merge_discovery(neighbors, discovered):
    """Merge active ICMP discovery latency/TTL into neighbor records."""
    for interface, hosts in discovered.items():
        for discovered_host in hosts:
            ip = discovered_host["ip"]
            matching = next(
                (n for n in neighbors if n["ip"] == ip and n["interface"] == interface),
                None,
            )

            if matching:
                matching["latency_ms"] = discovered_host["latency_ms"]
                matching["ttl"] = discovered_host.get("ttl")
                if "PING" not in matching["observed_by"]:
                    matching["observed_by"].append("PING")
            else:
                host = _empty_host(
                    ip=ip,
                    interface=interface,
                    mac="UNRESOLVED",
                    neighbor_state="PING",
                    status="ONLINE",
                    source="PING",
                )
                host["latency_ms"] = discovered_host["latency_ms"]
                host["ttl"] = discovered_host.get("ttl")
                neighbors.append(host)

    return neighbors


def ensure_gateway(neighbors, gateway, default_interface):
    """Ensure the default gateway is always represented in the topology."""
    if gateway == "UNKNOWN":
        return neighbors

    for neighbor in neighbors:
        if neighbor["ip"] == gateway:
            neighbor["name"] = "GATEWAY"
            if "ROUTE" not in neighbor["observed_by"]:
                neighbor["observed_by"].append("ROUTE")
            return neighbors

    neighbors.append(
        _empty_host(
            ip=gateway,
            interface=default_interface,
            mac="UNRESOLVED",
            neighbor_state="ROUTE",
            status="KNOWN",
            source="ROUTE",
        )
    )
    neighbors[-1]["name"] = "GATEWAY"
    return neighbors


def deduplicate_neighbors(neighbors):
    """Collapse multiple IP records sharing the same (interface, MAC) pair."""
    grouped = {}

    for neighbor in neighbors:
        mac = neighbor["mac"]
        if mac not in {"UNKNOWN", "UNRESOLVED"}:
            key = (neighbor["interface"], mac)
        else:
            key = (neighbor["interface"], neighbor["ip"])

        if key not in grouped:
            grouped[key] = neighbor.copy()
            grouped[key]["aliases"] = list(neighbor["aliases"])
            grouped[key]["observed_by"] = list(neighbor["observed_by"])
        else:
            existing = grouped[key]
            if neighbor["ip"] != existing["ip"] and neighbor["ip"] not in existing["aliases"]:
                existing["aliases"].append(neighbor["ip"])

            for source in neighbor["observed_by"]:
                if source not in existing["observed_by"]:
                    existing["observed_by"].append(source)

            if existing["latency_ms"] is None and neighbor["latency_ms"] is not None:
                existing["latency_ms"] = neighbor["latency_ms"]
            if existing.get("ttl") is None and neighbor.get("ttl") is not None:
                existing["ttl"] = neighbor.get("ttl")

    return list(grouped.values())


def resolve_hostname(ip):
    """Resolve reverse DNS name for an IP address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


def resolve_hostnames(neighbors):
    """Populate reverse DNS hostnames across neighbors."""
    for host in neighbors:
        host["hostname"] = resolve_hostname(host["ip"])


def host_sort_key(host):
    """Sort key ordering IPv4 addresses numerically."""
    try:
        return int(ipaddress.ip_address(host["ip"]))
    except ValueError:
        return 0


def assign_host_names(neighbors, gateway):
    """Assign deterministic GATEWAY or HOST-NN display labels."""
    neighbors.sort(key=host_sort_key)
    host_number = 1

    for host in neighbors:
        if host["ip"] == gateway or gateway in host["aliases"]:
            host["name"] = "GATEWAY"
        else:
            host["name"] = f"HOST-{host_number:02d}"
            host_number += 1
        host["node_id"] = get_node_id(host)
        host["os_hint"] = infer_os_hint(host)


def group_hosts_by_interface(interfaces, neighbors):
    """Group neighbor nodes under their local network interface."""
    groups = {
        interface["name"]: {"interface": interface, "hosts": []}
        for interface in interfaces
    }

    for host in neighbors:
        iface = host["interface"]
        if iface in groups:
            groups[iface]["hosts"].append(host)

    for group in groups.values():
        group["hosts"].sort(key=host_sort_key)

    return groups


def probe_discovered_hosts(neighbors, gateway, quiet=False):
    """Optionally probe open ports on discovered online non-gateway nodes."""
    for host in neighbors:
        if host["status"] != "ONLINE" or host["ip"] == gateway:
            continue
        if not quiet:
            print(f"[PROBE] Scanning {host['ip']} ({host['name']}) ...")
        host["ports"] = probe_host(host["ip"])
        host["os_hint"] = infer_os_hint(host)


def build_network(quiet=False, probe=False, sweep_all=False):
    """Gather local interfaces, default gateway, discovery results, and host graph."""
    gateway, default_interface = get_default_route()
    interfaces = get_interfaces()
    discovered = perform_discovery(
        interfaces, default_interface, quiet=quiet, include_upstream=sweep_all
    )

    neighbors = get_neighbors()
    neighbors = filter_neighbors(neighbors, discovered)
    neighbors = merge_discovery(neighbors, discovered)
    neighbors = ensure_gateway(neighbors, gateway, default_interface)
    neighbors = deduplicate_neighbors(neighbors)
    resolve_hostnames(neighbors)
    assign_host_names(neighbors, gateway)

    if probe:
        probe_discovered_hosts(neighbors, gateway, quiet=quiet)

    groups = group_hosts_by_interface(interfaces, neighbors)

    return {
        "hostname": socket.gethostname().upper(),
        "gateway": gateway,
        "default_interface": default_interface,
        "interfaces": interfaces,
        "neighbors": neighbors,
        "groups": groups,
        "discovered": discovered,
        "missing": [],
    }


def build_demo_network():
    """Return a realistic simulated Hacknet-style multi-subnet lab topology."""
    interfaces = [
        {"name": "eth0", "ip": "10.0.2.15", "prefix": 24, "network": "10.0.2.0/24"},
        {"name": "eth1", "ip": "192.168.56.101", "prefix": 24, "network": "192.168.56.0/24"},
        {"name": "tun0", "ip": "10.10.14.22", "prefix": 23, "network": "10.10.14.0/23"},
    ]
    neighbors = [
        {
            "name": "GATEWAY",
            "hostname": "nat-gw.local",
            "ip": "10.0.2.2",
            "aliases": [],
            "mac": "52:54:00:12:35:02",
            "vendor": "QEMU / KVM",
            "interface": "eth0",
            "neighbor_state": "REACHABLE",
            "status": "ONLINE",
            "latency_ms": 0.41,
            "ttl": 64,
            "observed_by": ["NEIGHBOR", "ROUTE"],
            "ports": [{"port": 53, "service": "dns", "banner": ""}],
            "last_probed": None,
            "tag": "SAFE",
            "note": "VirtualBox NAT Gateway",
            "history_state": "PRESENT",
            "first_seen": "2026-01-01T10:00:00+00:00",
            "last_seen": "2026-01-01T11:10:00+00:00",
            "seen_count": 4,
        },
        {
            "name": "HOST-01",
            "hostname": "vbox-host",
            "ip": "192.168.56.1",
            "aliases": [],
            "mac": "0a:00:27:00:00:01",
            "vendor": "VirtualBox Host-Only",
            "interface": "eth1",
            "neighbor_state": "REACHABLE",
            "status": "ONLINE",
            "latency_ms": 0.32,
            "ttl": 128,
            "observed_by": ["NEIGHBOR", "PING"],
            "ports": [],
            "last_probed": None,
            "tag": "SAFE",
            "note": "Host-Only Adapter",
            "history_state": "PRESENT",
            "first_seen": "2026-01-01T10:00:00+00:00",
            "last_seen": "2026-01-01T11:10:00+00:00",
            "seen_count": 4,
        },
        {
            "name": "HOST-02",
            "hostname": "metasploitable2.lab",
            "ip": "192.168.56.102",
            "aliases": [],
            "mac": "08:00:27:11:22:33",
            "vendor": "Oracle VirtualBox",
            "interface": "eth1",
            "neighbor_state": "REACHABLE",
            "status": "ONLINE",
            "latency_ms": 0.58,
            "ttl": 64,
            "observed_by": ["NEIGHBOR", "PING"],
            "ports": [
                {"port": 21, "service": "ftp", "banner": "220 (vsFTPd 2.3.4)"},
                {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1"},
                {"port": 23, "service": "telnet", "banner": ""},
                {"port": 80, "service": "http", "banner": "HTTP/1.1 200 OK"},
                {"port": 445, "service": "microsoft-ds", "banner": ""},
                {"port": 1524, "service": "ingreslock", "banner": ""},
                {"port": 3306, "service": "mysql", "banner": ""},
            ],
            "last_probed": "2026-01-01T11:08:00+00:00",
            "tag": "TARGET",
            "note": "Metasploitable2 practice target",
            "history_state": "NEW",
            "first_seen": "2026-01-01T11:08:00+00:00",
            "last_seen": "2026-01-01T11:10:00+00:00",
            "seen_count": 1,
        },
        {
            "name": "HOST-03",
            "hostname": "web-edge-01.htb",
            "ip": "10.10.14.5",
            "aliases": [],
            "mac": "UNRESOLVED",
            "vendor": "Unknown",
            "interface": "tun0",
            "neighbor_state": "PING",
            "status": "ONLINE",
            "latency_ms": 28.4,
            "ttl": 63,
            "observed_by": ["PING"],
            "ports": [
                {"port": 22, "service": "ssh", "banner": "SSH-2.0-OpenSSH_8.9p1"},
                {"port": 80, "service": "http", "banner": "HTTP/1.1 302 Found"},
                {"port": 8080, "service": "http-proxy", "banner": ""},
            ],
            "last_probed": "2026-01-01T11:09:00+00:00",
            "tag": "PWNED",
            "note": "Web foothold obtained",
            "history_state": "RETURNED",
            "first_seen": "2026-01-01T09:45:00+00:00",
            "last_seen": "2026-01-01T11:10:00+00:00",
            "seen_count": 2,
        },
        {
            "name": "HOST-04",
            "hostname": "dc-internal.htb",
            "ip": "10.10.14.12",
            "aliases": [],
            "mac": "UNRESOLVED",
            "vendor": "Unknown",
            "interface": "tun0",
            "neighbor_state": "ROUTE",
            "status": "KNOWN",
            "latency_ms": None,
            "ttl": None,
            "observed_by": ["ROUTE"],
            "ports": [
                {"port": 53, "service": "dns", "banner": ""},
                {"port": 135, "service": "msrpc", "banner": ""},
                {"port": 445, "service": "microsoft-ds", "banner": ""},
                {"port": 3389, "service": "ms-wbt-server", "banner": ""},
            ],
            "last_probed": None,
            "tag": "WATCH",
            "note": "Domain controller candidate",
            "history_state": "PRESENT",
            "first_seen": "2026-01-01T10:10:00+00:00",
            "last_seen": "2026-01-01T11:10:00+00:00",
            "seen_count": 3,
        },
    ]

    for host in neighbors:
        host["node_id"] = get_node_id(host)
        host["os_hint"] = infer_os_hint(host)

    missing = [
        {
            "id": "mac:08:00:27:aa:bb:cc",
            "ip": "192.168.56.109",
            "mac": "08:00:27:aa:bb:cc",
            "hostname": "dvwa-node.lab",
            "vendor": "Oracle VirtualBox",
            "interface": "eth1",
            "first_seen": "2026-01-01T09:00:00+00:00",
            "last_seen": "2026-01-01T10:40:00+00:00",
            "tag": "NONE",
            "note": "Powered off lab box",
            "ports": [],
        }
    ]

    return {
        "hostname": "KALI",
        "gateway": "10.0.2.2",
        "default_interface": "eth0",
        "interfaces": interfaces,
        "neighbors": neighbors,
        "groups": group_hosts_by_interface(interfaces, neighbors),
        "discovered": {"eth1": [neighbors[1], neighbors[2]]},
        "missing": missing,
    }
