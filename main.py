#!/usr/bin/env python3

# ============================================================
# NETMAP
# Version: 1.0
# File: main.py
# ============================================================

import argparse
import sys

from config import VERSION
from network import build_network
from history import apply_history
from renderer import (
    draw_map,
    draw_json,
)


def parse_arguments():

    parser = argparse.ArgumentParser(
        prog="netmap",

        description=(
            "Terminal-based local network "
            "topology mapper."
        )
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"netmap {VERSION}"
    )

    parser.add_argument(
        "--json",
        action="store_true",
        help=(
            "output network information "
            "as JSON"
        )
    )

    parser.add_argument(
        "--no-history",
        action="store_true",
        help=(
            "run without reading or "
            "updating persistent history"
        )
    )

    return parser.parse_args()


def main():

    args = parse_arguments()

    network = build_network(
            quiet=args.json
    )

    if not args.no_history:

        network = apply_history(
            network
        )

    else:

        network[
            "missing"
        ] = []

    if args.json:

        draw_json(
            network
        )

    else:

        draw_map(
            network
        )


if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        print(
            "\nNetmap interrupted."
        )

        sys.exit(130)
