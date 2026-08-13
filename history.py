# ============================================================
# NETMAP
# Version: 1.0
# File: history.py
#
# Persistent network history:
# - First seen
# - Last seen
# - Observation count
# - NEW / PRESENT / RETURNED
# - Missing node detection
# ============================================================

import json

from datetime import datetime

from config import (
    APP_DIR,
    STATE_FILE,
)


# ─────────────────────────────────────────────
# TIME
# ─────────────────────────────────────────────

def current_time():

    return (
        datetime.now()
        .astimezone()
        .isoformat(
            timespec="seconds"
        )
    )


# ─────────────────────────────────────────────
# NODE IDENTITY
# ─────────────────────────────────────────────

def get_node_id(host):

    mac = host.get("mac")

    if mac not in {
        None,
        "",
        "UNKNOWN",
        "UNRESOLVED",
    }:

        return (
            f"mac:{mac.lower()}"
        )

    return (
        f"ip:"
        f"{host.get('interface', 'UNKNOWN')}:"
        f"{host.get('ip', 'UNKNOWN')}"
    )


# ─────────────────────────────────────────────
# EMPTY STATE
# ─────────────────────────────────────────────

def empty_state():

    return {
        "version": 1,
        "nodes": {},
    }


# ─────────────────────────────────────────────
# LOAD STATE
# ─────────────────────────────────────────────

def load_state():

    if not STATE_FILE.exists():
        return empty_state()

    try:

        with STATE_FILE.open(
            "r",
            encoding="utf-8"
        ) as file:

            state = json.load(file)

    except (
        OSError,
        json.JSONDecodeError
    ):

        return empty_state()

    if not isinstance(
        state,
        dict
    ):
        return empty_state()

    if not isinstance(
        state.get("nodes"),
        dict
    ):
        return empty_state()

    return state


# ─────────────────────────────────────────────
# SAVE STATE
# ─────────────────────────────────────────────

def save_state(state):

    try:

        APP_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        temporary_file = (
            STATE_FILE.with_suffix(
                ".tmp"
            )
        )

        with temporary_file.open(
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                state,
                file,
                indent=4
            )

        temporary_file.replace(
            STATE_FILE
        )

    except OSError as error:

        print(
            f"[WARNING] "
            f"Could not save history: "
            f"{error}"
        )


# ─────────────────────────────────────────────
# CREATE RECORD
# ─────────────────────────────────────────────

def create_record(
    host,
    timestamp
):

    return {
        "ip":
            host.get("ip"),

        "mac":
            host.get("mac"),

        "hostname":
            host.get("hostname"),

        "interface":
            host.get("interface"),

        "first_seen":
            timestamp,

        "last_seen":
            timestamp,

        "seen_count":
            1,

        "was_present":
            True,
    }


# ─────────────────────────────────────────────
# APPLY HISTORY
# ─────────────────────────────────────────────

def apply_history(network):

    state = load_state()

    nodes = state["nodes"]

    timestamp = current_time()

    current_ids = set()

    for host in network[
        "neighbors"
    ]:

        node_id = get_node_id(
            host
        )

        current_ids.add(
            node_id
        )

        old_record = nodes.get(
            node_id
        )

        # NEW NODE
        if old_record is None:

            record = create_record(
                host,
                timestamp
            )

            nodes[
                node_id
            ] = record

            host[
                "history_state"
            ] = "NEW"

        # PREVIOUSLY KNOWN NODE
        else:

            previously_present = (
                old_record.get(
                    "was_present",
                    False
                )
            )

            if previously_present:

                host[
                    "history_state"
                ] = "PRESENT"

            else:

                host[
                    "history_state"
                ] = "RETURNED"

            old_record[
                "ip"
            ] = host.get("ip")

            old_record[
                "mac"
            ] = host.get("mac")

            old_record[
                "hostname"
            ] = host.get(
                "hostname"
            )

            old_record[
                "interface"
            ] = host.get(
                "interface"
            )

            old_record[
                "last_seen"
            ] = timestamp

            old_record[
                "seen_count"
            ] = (
                old_record.get(
                    "seen_count",
                    0
                )
                + 1
            )

            old_record[
                "was_present"
            ] = True

            record = old_record

        # Attach persistent history to the
        # current in-memory host model.

        host[
            "first_seen"
        ] = record[
            "first_seen"
        ]

        host[
            "last_seen"
        ] = record[
            "last_seen"
        ]

        host[
            "seen_count"
        ] = record[
            "seen_count"
        ]

    # ─────────────────────────────────────────
    # DETECT MISSING NODES
    # ─────────────────────────────────────────

    missing = []

    for (
        node_id,
        record
    ) in nodes.items():

        if node_id in current_ids:
            continue

        if record.get(
            "was_present",
            False
        ):

            missing.append(
                {
                    "id":
                        node_id,

                    "ip":
                        record.get(
                            "ip"
                        ),

                    "mac":
                        record.get(
                            "mac"
                        ),

                    "hostname":
                        record.get(
                            "hostname"
                        ),

                    "interface":
                        record.get(
                            "interface"
                        ),

                    "first_seen":
                        record.get(
                            "first_seen"
                        ),

                    "last_seen":
                        record.get(
                            "last_seen"
                        ),
                }
            )

        record[
            "was_present"
        ] = False

    network[
        "missing"
    ] = missing

    state[
        "last_run"
    ] = timestamp

    save_state(
        state
    )

    return network
