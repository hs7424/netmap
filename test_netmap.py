#!/usr/bin/env python3
"""Unit and rendering tests for NETMAP 2.0 (Hacknet Edition)."""

import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import config
import discovery
import history
import network
import renderer
import tui


class FakeWindow:
    """Minimal curses window mock for exercising NetmapTUI rendering paths."""

    def __init__(self, rows=32, cols=110):
        self.rows = rows
        self.cols = cols
        self.buffer = {}
        self.keys = [ord("T"), ord("t"), ord("b"), ord("g"), ord("L"), ord("+"), ord("-"), ord("c"), ord("q")]

    def getmaxyx(self):
        return self.rows, self.cols

    def erase(self):
        self.buffer.clear()

    def addstr(self, y, x, text, attr=0):
        if y < 0 or y >= self.rows or x < 0 or x >= self.cols:
            raise AssertionError(f"Out of bounds write at ({y}, {x})")
        if y == self.rows - 1 and x + len(text) >= self.cols:
            # Standard curses forbids writing into bottom-right corner
            if x + len(text) > self.cols:
                raise AssertionError("Overflow bottom-right")
        self.buffer[(y, x)] = text

    def move(self, y, x):
        pass

    def refresh(self):
        pass

    def nodelay(self, flag):
        pass

    def keypad(self, flag):
        pass

    def getch(self):
        return self.keys.pop(0) if self.keys else ord("q")


class TestNetmap2(unittest.TestCase):
    def test_oui_vendor_and_os_hint(self):
        ifaces = [
            {"name": "eth0", "ip": "10.0.2.15", "prefix": 24, "network": "10.0.2.0/24"},
            {"name": "eth2", "ip": "192.168.56.105", "prefix": 24, "network": "192.168.56.0/24"},
        ]
        self.assertEqual([i["name"] for i in discovery.get_discovery_interfaces(ifaces, "eth0")], ["eth2"])
        self.assertEqual(
            [i["name"] for i in discovery.get_discovery_interfaces(ifaces, "eth0", include_upstream=True)],
            ["eth0", "eth2"],
        )
        self.assertEqual(network.lookup_vendor("08:00:27:11:22:33"), "Oracle VirtualBox")
        self.assertEqual(network.lookup_vendor("0a:00:27:00:00:01"), "VirtualBox Host-Only")
        self.assertEqual(network.lookup_vendor("UNRESOLVED"), "Unknown")

        win_host = {"ports": [{"port": 3389, "service": "rdp"}], "ttl": 128, "vendor": "Unknown"}
        self.assertEqual(network.infer_os_hint(win_host), "Windows")
        lin_host = {"ports": [{"port": 22, "service": "ssh"}], "ttl": 64, "vendor": "Oracle VirtualBox"}
        self.assertEqual(network.infer_os_hint(lin_host), "Linux / Unix")

    def test_history_lifecycle_and_annotations(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp)
            state_file = app_dir / "netmap_state.json"
            with mock.patch.object(history, "APP_DIR", app_dir), mock.patch.object(history, "STATE_FILE", state_file):
                net1 = network.build_demo_network()
                net1["neighbors"] = [net1["neighbors"][1]]
                res1 = history.apply_history(net1)
                self.assertEqual(res1["neighbors"][0]["history_state"], "NEW")

                # Persist tag, note, and probed ports
                history.update_host_metadata(
                    res1["neighbors"][0],
                    tag="TARGET",
                    note="Lab target 1",
                    ports=[{"port": 22, "service": "ssh", "banner": "OpenSSH"}],
                    persist=True,
                )

                # Second run with host absent -> shows up in missing
                net2 = network.build_demo_network()
                net2["neighbors"] = []
                res2 = history.apply_history(net2)
                self.assertEqual(len(res2["missing"]), 1)
                self.assertEqual(res2["missing"][0]["tag"], "TARGET")

                # Third run with host back -> RETURNED with preserved note & ports
                net3 = network.build_demo_network()
                net3["neighbors"] = [net3["neighbors"][1]]
                net3["neighbors"][0]["ports"] = []
                res3 = history.apply_history(net3)
                self.assertEqual(res3["neighbors"][0]["history_state"], "RETURNED")
                self.assertEqual(res3["neighbors"][0]["tag"], "TARGET")
                self.assertEqual(res3["neighbors"][0]["note"], "Lab target 1")
                self.assertEqual(res3["neighbors"][0]["ports"][0]["port"], 22)

    def test_probe_host_real_local_socket(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def accept_once():
            conn, _ = srv.accept()
            conn.sendall(b"220 Hacknet-Test-FTP\r\n")
            conn.close()

        t = threading.Thread(target=accept_once, daemon=True)
        t.start()
        try:
            open_ports = discovery.probe_host("127.0.0.1", ports={port: "ftp-test"}, timeout=0.5)
            self.assertEqual(len(open_ports), 1)
            self.assertEqual(open_ports[0]["port"], port)
            self.assertEqual(open_ports[0]["service"], "ftp-test")
            self.assertIn("Hacknet-Test-FTP", open_ports[0]["banner"])
        finally:
            srv.close()

    def test_braille_canvas_and_graph_layout(self):
        canvas = tui.BrailleCanvas(20, 10)
        canvas.draw_line(1, 1, 30, 30, color_pair=1)
        canvas.draw_circle(15, 15, 5, color_pair=2)
        cells = list(canvas.iter_cells())
        self.assertTrue(len(cells) > 10)
        for _, _, ch, _ in cells:
            self.assertTrue(0x2801 <= ord(ch) <= 0x28FF)

        net = network.build_demo_network()
        nodes, edges = tui.build_graph(net, show_missing=True)
        self.assertGreaterEqual(len(nodes), 8)
        self.assertGreaterEqual(len(edges), 7)

        pos = tui.compute_layout(nodes, edges, 80, 24)
        self.assertEqual(set(pos.keys()), {n["id"] for n in nodes})
        for x, y in pos.values():
            self.assertTrue(0 <= x < 80)
            self.assertTrue(0 <= y < 24)

    def test_tui_loop_with_mock_curses(self):
        fake_curses = types.SimpleNamespace(
            COLORS=256,
            COLOR_PAIRS=64,
            COLOR_BLACK=0,
            COLOR_RED=1,
            COLOR_GREEN=2,
            COLOR_YELLOW=3,
            COLOR_BLUE=4,
            COLOR_MAGENTA=5,
            COLOR_CYAN=6,
            COLOR_WHITE=7,
            A_BOLD=1,
            A_REVERSE=2,
            KEY_RIGHT=261,
            KEY_LEFT=260,
            KEY_UP=259,
            KEY_DOWN=258,
            KEY_BTAB=353,
            KEY_ENTER=343,
            KEY_BACKSPACE=263,
            KEY_MOUSE=409,
            ALL_MOUSE_EVENTS=1,
            error=Exception,
            start_color=lambda: None,
            use_default_colors=lambda: None,
            init_pair=lambda *a: None,
            color_pair=lambda n: n,
            curs_set=lambda n: None,
            mousemask=lambda m: None,
        )
        net = network.build_demo_network()
        win = FakeWindow(rows=30, cols=100)
        with mock.patch.object(tui, "curses", fake_curses):
            app = tui.NetmapTUI(win, net, theme="hacknet", use_history=False, demo=True)
            app.loop()
            rendered = " ".join(win.buffer.values())
            self.assertIn("NETMAP", rendered)
            self.assertIn("NODE INSPECTOR", rendered)

            # Test command mode actions & refined YoRHa 256-color render
            app._handle_command("tag pwned")
            app._handle_command("note verified box")
            app._handle_command("theme yorha")
            self.assertEqual(app.theme, "yorha")
            app.render()
            yorha_rendered = " ".join(win.buffer.values())
            self.assertIn("TOPOLOGY MATRIX // YoRHa", yorha_rendered)

    def test_cli_demo_tree_and_json(self):
        net = network.build_demo_network()
        buf = io.StringIO()
        with redirect_stdout(buf):
            renderer.draw_map(net)
        out = buf.getvalue()
        self.assertIn("N E T M A P", out)
        self.assertIn("METASPLOITABLE2" if "METASPLOITABLE2" in out else "metasploitable2.lab", out)
        self.assertIn("MISSING", out)

        root = Path(__file__).resolve().parent
        res_json = subprocess.run(
            [sys.executable, str(root / "main.py"), "--demo", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        parsed = json.loads(res_json.stdout)
        self.assertEqual(parsed["hostname"], "KALI")
        self.assertGreaterEqual(len(parsed["neighbors"]), 5)


if __name__ == "__main__":
    unittest.main()
