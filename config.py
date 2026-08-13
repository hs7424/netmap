# ============================================================
# NETMAP
# Version: 1.0
# File: config.py
# ============================================================

from pathlib import Path


VERSION = "1.0"

MAX_DISCOVERY_HOSTS = 256
PING_TIMEOUT = 1
PING_WORKERS = 32


# ─────────────────────────────────────────────
# APPLICATION PATHS
# ─────────────────────────────────────────────

APP_DIR = (
    Path.home()
    / ".local"
    / "share"
    / "netmap"
)

STATE_FILE = (
    APP_DIR
    / "netmap_state.json"
)


# ─────────────────────────────────────────────
# ANSI COLORS
# ─────────────────────────────────────────────

RESET = "\033[0m"
GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
DIM = "\033[2m"
BOLD = "\033[1m"
