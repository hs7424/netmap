# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: config.py
# ============================================================

from pathlib import Path

VERSION = "2.0"

MAX_DISCOVERY_HOSTS = 256
PING_TIMEOUT = 1
PING_WORKERS = 32

PROBE_TIMEOUT = 0.35
PROBE_WORKERS = 32

# Common cybersecurity lab & infrastructure ports for Hacknet-style quick probe
DEFAULT_PROBE_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    512: "exec",
    513: "login",
    514: "shell",
    1099: "rmiregistry",
    1433: "mssql",
    1524: "ingreslock",
    2049: "nfs",
    2121: "ccproxy-ftp",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    6667: "irc",
    8009: "ajp13",
    8080: "http-proxy",
    8180: "tomcat",
    8443: "https-alt",
}

NODE_TAGS = ("NONE", "TARGET", "PWNED", "WATCH", "SAFE")

# Built-in OUI prefixes (normalized lowercase aa:bb:cc) for common lab / VM vendors
BUILTIN_OUI_VENDORS = {
    "08:00:27": "Oracle VirtualBox",
    "0a:00:27": "VirtualBox Host-Only",
    "52:54:00": "QEMU / KVM",
    "00:0c:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "00:15:5d": "Microsoft Hyper-V",
    "00:1c:42": "Parallels",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "28:cd:c1": "Raspberry Pi",
    "00:16:3e": "Xen Virtual",
}

NMAP_MAC_PREFIXES_PATHS = (
    Path("/usr/share/nmap/nmap-mac-prefixes"),
    Path("/usr/local/share/nmap/nmap-mac-prefixes"),
)

# ─────────────────────────────────────────────
# APPLICATION PATHS
# ─────────────────────────────────────────────

APP_DIR = Path.home() / ".local" / "share" / "netmap"
STATE_FILE = APP_DIR / "netmap_state.json"

# ─────────────────────────────────────────────
# ANSI COLORS (CLI --tree renderer)
# ─────────────────────────────────────────────

RESET = "\033[0m"
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
DIM = "\033[2m"
BOLD = "\033[1m"
