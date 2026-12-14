# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: history.py
# ============================================================

from datetime import datetime
import json

from config import APP_DIR, STATE_FILE


def current_time():
    """Return local ISO-8601 timestamp with second precision."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def get_node_id(host):
    """Build stable persistent identifier using MAC when known, else interface+IP."""
    mac = host.get("mac")
    if mac not in {None, "", "UNKNOWN", "UNRESOLVED"}:
        return f"mac:{mac.lower()}"
    return f"ip:{host.get('interface', 'UNKNOWN')}:{host.get('ip', 'UNKNOWN')}"


def empty_state():
    """Return empty v2 state schema."""
    return {"version": 2, "nodes": {}}


def load_state():
    """Load persistent node history and annotations safely."""
    if not STATE_FILE.exists():
        return empty_state()

    try:
        with STATE_FILE.open("r", encoding="utf-8") as file:
            state = json.load(file)
    except (OSError, json.JSONDecodeError):
        return empty_state()

    if not isinstance(state, dict) or not isinstance(state.get("nodes"), dict):
        return empty_state()

    state["version"] = 2
    return state


def save_state(state):
    """Atomically persist state JSON to disk."""
    try:
        APP_DIR.mkdir(parents=True, exist_ok=True)
        temporary_file = STATE_FILE.with_suffix(".tmp")
        with temporary_file.open("w", encoding="utf-8") as file:
            json.dump(state, file, indent=4)
        temporary_file.replace(STATE_FILE)
    except OSError as error:
        print(f"[WARNING] Could not save history: {error}")


def create_record(host, timestamp):
    """Create initial persistent record for a newly observed node."""
    return {
        "ip": host.get("ip"),
        "mac": host.get("mac"),
        "hostname": host.get("hostname"),
        "vendor": host.get("vendor"),
        "interface": host.get("interface"),
        "first_seen": timestamp,
        "last_seen": timestamp,
        "seen_count": 1,
        "was_present": True,
        "tag": host.get("tag", "NONE"),
        "note": host.get("note", ""),
        "ports": host.get("ports", []),
        "last_probed": host.get("last_probed"),
    }


def apply_history(network):
    """Correlate current network nodes with persistent history and missing hosts."""
    state = load_state()
    nodes = state["nodes"]
    timestamp = current_time()
    current_ids = set()

    for host in network["neighbors"]:
        node_id = get_node_id(host)
        host["node_id"] = node_id
        current_ids.add(node_id)

        old_record = nodes.get(node_id)
        if old_record is None:
            record = create_record(host, timestamp)
            nodes[node_id] = record
            host["history_state"] = "NEW"
        else:
            previously_present = old_record.get("was_present", False)
            host["history_state"] = "PRESENT" if previously_present else "RETURNED"

            old_record["ip"] = host.get("ip")
            old_record["mac"] = host.get("mac")
            old_record["hostname"] = host.get("hostname")
            old_record["vendor"] = host.get("vendor") or old_record.get("vendor")
            old_record["interface"] = host.get("interface")
            old_record["last_seen"] = timestamp
            old_record["seen_count"] = old_record.get("seen_count", 0) + 1
            old_record["was_present"] = True
            if host.get("ports"):
                old_record["ports"] = host["ports"]
                old_record["last_probed"] = host.get("last_probed") or timestamp
            record = old_record

        host["first_seen"] = record["first_seen"]
        host["last_seen"] = record["last_seen"]
        host["seen_count"] = record["seen_count"]
        host["tag"] = record.get("tag", "NONE")
        host["note"] = record.get("note", "")
        if not host.get("ports") and record.get("ports"):
            host["ports"] = record["ports"]
            host["last_probed"] = record.get("last_probed")

    missing = []
    for node_id, record in nodes.items():
        if node_id in current_ids:
            continue
        if record.get("was_present", False):
            missing.append(
                {
                    "id": node_id,
                    "ip": record.get("ip"),
                    "mac": record.get("mac"),
                    "hostname": record.get("hostname"),
                    "vendor": record.get("vendor"),
                    "interface": record.get("interface"),
                    "first_seen": record.get("first_seen"),
                    "last_seen": record.get("last_seen"),
                    "tag": record.get("tag", "NONE"),
                    "note": record.get("note", ""),
                    "ports": record.get("ports", []),
                }
            )
        record["was_present"] = False

    network["missing"] = missing
    state["last_run"] = timestamp
    save_state(state)
    return network


def update_host_metadata(host, tag=None, note=None, ports=None, persist=True):
    """Update runtime and persistent tag, note, or probed ports for a host."""
    if tag is not None:
        host["tag"] = tag
    if note is not None:
        host["note"] = note
    if ports is not None:
        host["ports"] = ports
        host["last_probed"] = current_time()

    if not persist:
        return

    node_id = host.get("node_id") or get_node_id(host)
    state = load_state()
    record = state["nodes"].get(node_id)
    if record is None:
        record = create_record(host, current_time())
        state["nodes"][node_id] = record
    if tag is not None:
        record["tag"] = tag
    if note is not None:
        record["note"] = note
    if ports is not None:
        record["ports"] = ports
        record["last_probed"] = host["last_probed"]
    save_state(state)
