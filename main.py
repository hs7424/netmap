#!/usr/bin/env python3

# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: main.py
# ============================================================

import argparse
import sys
import time

from config import VERSION
from history import apply_history
from network import build_demo_network, build_network
from renderer import draw_json, draw_map
from tui import run_tui


def parse_arguments():
    parser = argparse.ArgumentParser(
        prog="netmap",
        description="Hacknet-style interactive network topology mapper & lab recon HUD.",
    )
    parser.add_argument("--version", action="version", version=f"netmap {VERSION}")

    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tui", action="store_true", help="launch interactive 2D Hacknet NetMap (default in TTY)")
    mode.add_argument("--tree", action="store_true", help="output ASCII topology tree and exit")
    mode.add_argument("--json", action="store_true", help="output network information as JSON")

    parser.add_argument("--probe", action="store_true", help="probe common TCP ports on online hosts")
    parser.add_argument("--sweep-all", action="store_true", help="also sweep the upstream/default /24 subnet")
    parser.add_argument("--no-history", action="store_true", help="run without reading or updating persistent history")
    parser.add_argument("--theme", choices=("hacknet", "yorha"), default="hacknet", help="initial TUI color theme")
    parser.add_argument("--watch", nargs="?", const=15, type=int, default=0, metavar="SEC", help="auto-rescan interval in seconds")
    parser.add_argument("--demo", action="store_true", help="load simulated Hacknet multi-subnet lab topology")
    return parser.parse_args()


def load_model(args, quiet=False):
    if args.demo:
        return build_demo_network()

    network = build_network(quiet=quiet, probe=args.probe, sweep_all=args.sweep_all)
    if not args.no_history:
        network = apply_history(network)
    else:
        network["missing"] = []
    return network


def main():
    args = parse_arguments()

    use_tui = args.tui or (not args.tree and not args.json and sys.stdout.isatty())

    if use_tui:
        network = load_model(args, quiet=True)
        run_tui(
            network,
            theme=args.theme,
            use_history=not args.no_history,
            watch_interval=args.watch,
            demo=args.demo,
        )
        return

    if args.json:
        network = load_model(args, quiet=True)
        draw_json(network)
        return

    if args.watch and args.watch > 0:
        while True:
            print("\033[2J\033[H", end="")
            network = load_model(args, quiet=False)
            draw_map(network)
            time.sleep(args.watch)
    else:
        network = load_model(args, quiet=False)
        draw_map(network)


def cli():
    try:
        main()
    except KeyboardInterrupt:
        print("\nNetmap interrupted.")
        sys.exit(130)


if __name__ == "__main__":
    cli()
