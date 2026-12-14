# ============================================================
# NETMAP
# Version: 2.0 (Hacknet Edition)
# File: tui.py
# ============================================================

try:
    import curses
except ImportError:  # pragma: no cover
    curses = None
from datetime import datetime
import math
import queue
import threading
import time

from config import NODE_TAGS, VERSION
from discovery import ping_host, probe_host, run_nmap_scan
from history import apply_history, update_host_metadata
from network import build_network, infer_os_hint


# Unicode Braille dot bitmasks: column (0..1), row (0..3)
_BRAILLE_BITS = (
    (0x01, 0x08),
    (0x02, 0x10),
    (0x04, 0x20),
    (0x40, 0x80),
)


class BrailleCanvas:
    """Sub-pixel 2x4 monochrome/colored drawing surface rendered via Unicode Braille."""

    def __init__(self, width_chars, height_chars):
        self.w_chars = max(1, width_chars)
        self.h_chars = max(1, height_chars)
        self.w_px = self.w_chars * 2
        self.h_px = self.h_chars * 4
        self.cells = [0] * (self.w_chars * self.h_chars)
        self.colors = [0] * (self.w_chars * self.h_chars)

    def set_px(self, px, py, color_pair=0):
        if px < 0 or py < 0 or px >= self.w_px or py >= self.h_px:
            return
        cx, rx = divmod(px, 2)
        cy, ry = divmod(py, 4)
        idx = cy * self.w_chars + cx
        self.cells[idx] |= _BRAILLE_BITS[ry][rx]
        if color_pair:
            self.colors[idx] = color_pair

    def draw_line(self, x0, y0, x1, y1, color_pair=0, dashed=False):
        x0, y0, x1, y1 = int(round(x0)), int(round(y0)), int(round(x1)), int(round(y1))
        dx = abs(x1 - x0)
        dy = -abs(y1 - y0)
        sx = 1 if x0 < x1 else -1
        sy = 1 if y0 < y1 else -1
        err = dx + dy
        step = 0
        while True:
            if not dashed or (step % 4) < 2:
                self.set_px(x0, y0, color_pair)
            if x0 == x1 and y0 == y1:
                break
            e2 = 2 * err
            if e2 >= dy:
                err += dy
                x0 += sx
            if e2 <= dx:
                err += dx
                y0 += sy
            step += 1

    def draw_circle(self, cx, cy, radius, color_pair=0):
        cx, cy, r = int(round(cx)), int(round(cy)), max(1, int(round(radius)))
        steps = max(16, r * 6)
        for i in range(steps):
            ang = (2.0 * math.pi * i) / steps
            px = int(round(cx + r * math.cos(ang)))
            py = int(round(cy + r * math.sin(ang)))
            self.set_px(px, py, color_pair)

    def iter_cells(self):
        """Yield (char_x, char_y, braille_char, color_pair) for every non-empty cell."""
        for cy in range(self.h_chars):
            row_off = cy * self.w_chars
            for cx in range(self.w_chars):
                bits = self.cells[row_off + cx]
                if bits:
                    yield cx, cy, chr(0x2800 + bits), self.colors[row_off + cx]


def build_graph(network, show_missing=True):
    """Convert network model into graph nodes & edges centered on LOCAL."""
    nodes = []
    edges = []

    local_id = "LOCAL"
    nodes.append(
        {
            "id": local_id,
            "kind": "LOCAL",
            "label": network["hostname"],
            "sub": "127.0.0.1",
            "status": "LOCAL",
            "tag": "SAFE",
            "history_state": "PRESENT",
            "host": None,
            "interface": None,
        }
    )

    iface_ids = {}
    for iface in network["interfaces"]:
        iid = f"IFACE:{iface['name']}"
        iface_ids[iface["name"]] = iid
        is_up = iface["name"] == network["default_interface"]
        nodes.append(
            {
                "id": iid,
                "kind": "IFACE",
                "label": iface["name"],
                "sub": f"{iface['ip']}/{iface['prefix']}",
                "status": "UPSTREAM" if is_up else "LAB",
                "tag": "NONE",
                "history_state": "PRESENT",
                "host": None,
                "interface": iface,
            }
        )
        edges.append((local_id, iid, "LINK"))

    for host in network["neighbors"]:
        hid = f"HOST:{host.get('node_id', host['ip'])}"
        kind = "GATEWAY" if host["name"] == "GATEWAY" else "HOST"
        nodes.append(
            {
                "id": hid,
                "kind": kind,
                "label": host["hostname"].split(".")[0] if host.get("hostname") else host["name"],
                "sub": host["ip"],
                "status": host["status"],
                "tag": host.get("tag", "NONE"),
                "history_state": host.get("history_state", "PRESENT"),
                "host": host,
                "interface": None,
            }
        )
        parent = iface_ids.get(host["interface"], local_id)
        edges.append((parent, hid, "HOST"))

    if show_missing:
        for ghost in network.get("missing", []):
            gid = f"MISSING:{ghost.get('id', ghost.get('ip'))}"
            label = (ghost.get("hostname") or ghost.get("ip") or "GHOST").split(".")[0]
            nodes.append(
                {
                    "id": gid,
                    "kind": "MISSING",
                    "label": label,
                    "sub": ghost.get("ip") or "?",
                    "status": "MISSING",
                    "tag": ghost.get("tag", "NONE"),
                    "history_state": "MISSING",
                    "host": ghost,
                    "interface": None,
                }
            )
            parent = iface_ids.get(ghost.get("interface"), local_id)
            edges.append((parent, gid, "MISSING"))

    return nodes, edges


def compute_layout(nodes, edges, width_chars, height_chars, zoom=1.0, pan_x=0.0, pan_y=0.0):
    """Compute Hacknet-style radial hub-and-spoke 2D node positions in character coords."""
    if width_chars < 10 or height_chars < 6:
        return {n["id"]: (width_chars // 2, height_chars // 2) for n in nodes}

    cx = width_chars * 0.5 + pan_x
    cy = height_chars * 0.5 + pan_y

    # Aspect ratio correction: terminal cells are roughly 2x taller than wide
    rx_scale = width_chars * 0.40 * zoom
    ry_scale = height_chars * 0.40 * zoom

    pos = {"LOCAL": [cx, cy]}

    ifaces = [n for n in nodes if n["kind"] == "IFACE"]
    n_if = max(1, len(ifaces))
    children_map = {n["id"]: [] for n in ifaces}
    orphans = []

    parent_lookup = {}
    for src, dst, _ in edges:
        parent_lookup[dst] = src

    for n in nodes:
        if n["kind"] in ("LOCAL", "IFACE"):
            continue
        parent = parent_lookup.get(n["id"], "LOCAL")
        if parent in children_map:
            children_map[parent].append(n)
        else:
            orphans.append(n)

    base_angle = -math.pi / 2.0
    for idx, iface_node in enumerate(ifaces):
        ang = base_angle + (2.0 * math.pi * idx) / n_if
        ix = cx + math.cos(ang) * (rx_scale * 0.44)
        iy = cy + math.sin(ang) * (ry_scale * 0.44)
        pos[iface_node["id"]] = [ix, iy]

        kids = children_map[iface_node["id"]]
        m = len(kids)
        if m == 0:
            continue

        fan_span = min(math.pi * 1.15, (2.0 * math.pi / n_if) * 0.90) if n_if > 1 else 2.0 * math.pi * 0.85
        for k_idx, child in enumerate(kids):
            if m == 1:
                c_ang = ang
            elif n_if == 1:
                c_ang = ang + (2.0 * math.pi * k_idx) / m
            else:
                offset = -fan_span / 2.0 + (fan_span * k_idx) / (m - 1)
                c_ang = ang + offset
            ring_mult = 0.92 if (k_idx % 2 == 0 or m <= 4) else 0.72
            hx = cx + math.cos(c_ang) * (rx_scale * ring_mult)
            hy = cy + math.sin(c_ang) * (ry_scale * ring_mult)
            pos[child["id"]] = [hx, hy]

    for o_idx, orph in enumerate(orphans):
        ang = (2.0 * math.pi * o_idx) / max(1, len(orphans))
        pos[orph["id"]] = [cx + math.cos(ang) * rx_scale * 0.85, cy + math.sin(ang) * ry_scale * 0.85]

    # Gentle repulsion pass so node labels do not collide
    node_ids = list(pos.keys())
    for _ in range(18):
        for i in range(len(node_ids)):
            a = node_ids[i]
            if a == "LOCAL":
                continue
            for j in range(len(node_ids)):
                if i == j:
                    continue
                b = node_ids[j]
                dx = pos[a][0] - pos[b][0]
                dy = (pos[a][1] - pos[b][1]) * 2.0
                dist = math.hypot(dx, dy)
                min_dist = 12.0
                if dist < 0.01:
                    dx, dy, dist = 1.0, 0.5, 1.12
                if dist < min_dist:
                    push = (min_dist - dist) * 0.16
                    pos[a][0] += (dx / dist) * push
                    pos[a][1] += (dy / dist) * (push * 0.5)

    # Clamp neatly inside canvas borders
    margin_x = 8
    margin_y = 3
    final_pos = {}
    for nid, (px, py) in pos.items():
        clamped_x = int(round(max(margin_x, min(width_chars - margin_x - 1, px))))
        clamped_y = int(round(max(margin_y, min(height_chars - margin_y - 1, py))))
        final_pos[nid] = (clamped_x, clamped_y)
    return final_pos


def _safe_addstr(win, y, x, text, attr=0):
    """Write text safely clipped inside curses window boundaries."""
    max_y, max_x = win.getmaxyx()
    if y < 0 or y >= max_y or x >= max_x:
        return
    if x < 0:
        text = text[-x:]
        x = 0
    avail = max_x - x
    if avail <= 0 or not text:
        return
    # Avoid writing into the bottom-right corner cell which raises curses.error
    if y == max_y - 1 and avail == max_x - x and len(text) >= avail:
        text = text[: max(0, avail - 1)]
    else:
        text = text[:avail]
    if not text:
        return
    try:
        win.addstr(y, x, text, attr)
    except curses.error:
        pass


class NetmapTUI:
    """Interactive Hacknet-style 2D network topology mapper TUI."""

    def __init__(self, stdscr, network, theme="hacknet", use_history=True, watch_interval=0, demo=False):
        self.stdscr = stdscr
        self.network = network
        self.theme = theme
        self.use_history = use_history
        self.watch_interval = watch_interval
        self.demo = demo

        self.show_missing = True
        self.show_labels = True
        self.zoom = 1.0
        self.pan_x = 0.0
        self.pan_y = 0.0
        self.frame = 0
        self.busy = False
        self.status_msg = "READY"

        self.events = []
        self.task_queue = queue.Queue()
        self.bounce_chain = []

        self.nodes, self.edges = build_graph(self.network, show_missing=self.show_missing)
        self.selected_idx = 0
        # Default selection to first interesting target/host if available
        for idx, node in enumerate(self.nodes):
            if node["kind"] in ("HOST", "GATEWAY"):
                self.selected_idx = idx
                break

        self.cmd_mode = None  # None | "CMD" | "NOTE"
        self.cmd_buf = ""
        self.last_watch_scan = time.monotonic()
        self.last_positions = {}

        self._log("NETMAP 2.0 // HACKNET TOPOLOGY INITIALIZED")
        self._log(f"LOCAL: {network['hostname']} | GW: {network['gateway']} ({network['default_interface']})")
        new_nodes = [h["name"] for h in network["neighbors"] if h.get("history_state") == "NEW"]
        if new_nodes:
            self._log(f"[!] NEW NODE(S) DETECTED: {', '.join(new_nodes)}")

    def _log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.events.append(f"[{ts}] {msg}")
        if len(self.events) > 80:
            self.events = self.events[-80:]

    def _init_colors(self):
        curses.start_color()
        try:
            curses.use_default_colors()
            bg = -1
        except curses.error:
            bg = curses.COLOR_BLACK

        has_256 = getattr(curses, "COLORS", 8) >= 256 and getattr(curses, "COLOR_PAIRS", 8) >= 16

        if self.theme == "yorha":
            if has_256:
                curses.init_pair(1, 180, bg)    # Primary YoRHa warm sand (#d7af87)
                curses.init_pair(2, 187, bg)    # YoRHa cream text (#d7d7af / #d7d1bc)
                curses.init_pair(3, 108, bg)    # YoRHa muted olive (#87af87)
                curses.init_pair(4, 167, bg)    # YoRHa terracotta alert (#d75f5f)
                curses.init_pair(5, 179, bg)    # YoRHa amber gold (#d7af5f)
                curses.init_pair(6, 240, bg)    # Subtle umber-gray grid & borders
                curses.init_pair(7, 223, bg)    # Bright parchment bounce path
                curses.init_pair(8, 235, 187)   # Charcoal text on YoRHa beige bar
                curses.init_pair(9, 187, 238)   # Cream text on dark umber bar (#4b483f)
                curses.init_pair(10, 245, bg)   # Warm muted label/timestamp gray
            else:
                curses.init_pair(1, curses.COLOR_YELLOW, bg)
                curses.init_pair(2, curses.COLOR_WHITE, bg)
                curses.init_pair(3, curses.COLOR_GREEN, bg)
                curses.init_pair(4, curses.COLOR_RED, bg)
                curses.init_pair(5, curses.COLOR_YELLOW, bg)
                curses.init_pair(6, curses.COLOR_WHITE, bg)
                curses.init_pair(7, curses.COLOR_CYAN, bg)
                curses.init_pair(8, curses.COLOR_BLACK, curses.COLOR_WHITE)
                curses.init_pair(9, curses.COLOR_WHITE, curses.COLOR_BLACK)
                curses.init_pair(10, curses.COLOR_WHITE, bg)
        else:
            if has_256:
                curses.init_pair(1, 45, bg)     # Hacknet electric cyan
                curses.init_pair(2, 255, bg)    # Crisp white
                curses.init_pair(3, 84, bg)     # Online/pwned emerald
                curses.init_pair(4, 196, bg)    # Target/alert red
                curses.init_pair(5, 221, bg)    # Returned/known amber
                curses.init_pair(6, 24, bg)     # Deep Hacknet radar slate-blue
                curses.init_pair(7, 177, bg)    # Bounce path violet
                curses.init_pair(8, 232, 45)    # Dark text on Hacknet cyan bar
                curses.init_pair(9, 252, 236)   # Light gray on dark slate footer
                curses.init_pair(10, 245, bg)   # Muted label/timestamp gray
            else:
                curses.init_pair(1, curses.COLOR_CYAN, bg)
                curses.init_pair(2, curses.COLOR_WHITE, bg)
                curses.init_pair(3, curses.COLOR_GREEN, bg)
                curses.init_pair(4, curses.COLOR_RED, bg)
                curses.init_pair(5, curses.COLOR_YELLOW, bg)
                curses.init_pair(6, curses.COLOR_BLUE, bg)
                curses.init_pair(7, curses.COLOR_MAGENTA, bg)
                curses.init_pair(8, curses.COLOR_BLACK, curses.COLOR_CYAN)
                curses.init_pair(9, curses.COLOR_WHITE, curses.COLOR_BLACK)
                curses.init_pair(10, curses.COLOR_WHITE, bg)

    def _selected_node(self):
        if not self.nodes:
            return None
        self.selected_idx = max(0, min(self.selected_idx, len(self.nodes) - 1))
        return self.nodes[self.selected_idx]

    def _find_route_edges(self, target_id):
        """Return set of (u, v) edge keys along route from LOCAL to target_id."""
        parent = {}
        for u, v, _ in self.edges:
            parent[v] = u
        chain = []
        cur = target_id
        seen = set()
        while cur in parent and cur not in seen:
            seen.add(cur)
            p = parent[cur]
            chain.append((p, cur))
            cur = p
        chain.reverse()
        return chain

    def _refresh_graph(self, preserve_id=None):
        self.nodes, self.edges = build_graph(self.network, show_missing=self.show_missing)
        if preserve_id:
            for i, n in enumerate(self.nodes):
                if n["id"] == preserve_id:
                    self.selected_idx = i
                    return
        self.selected_idx = min(self.selected_idx, max(0, len(self.nodes) - 1))

    def _start_scan(self, sweep_all=False):
        if self.busy:
            self._log("BUSY: operation already running")
            return
        if self.demo:
            self._log("DEMO MODE: simulated rescan complete")
            return

        self.busy = True
        self.status_msg = "FULL SWEEP..." if sweep_all else "SCANNING SUBNETS..."
        self._log("DISCOVERY: full sweep (incl. upstream)..." if sweep_all else "DISCOVERY: sweeping lab interfaces...")

        def worker():
            try:
                net = build_network(quiet=True, probe=False, sweep_all=sweep_all)
                if self.use_history:
                    net = apply_history(net)
                self.task_queue.put(("SCAN_DONE", net))
            except Exception as exc:
                self.task_queue.put(("ERROR", f"Scan failed: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _start_probe(self, node=None, deep_nmap=False):
        if self.busy:
            self._log("BUSY: operation already running")
            return
        node = node or self._selected_node()
        if not node or node.get("host") is None or node["kind"] == "MISSING":
            self._log("PROBE: select an active host node first")
            return

        host = node["host"]
        ip = host["ip"]
        mode_name = "NMAP" if deep_nmap else "PROBE"
        self.busy = True
        self.status_msg = f"{mode_name} {ip}..."
        self._log(f"{mode_name} -> {ip} ({node['label']}) ...")

        def worker():
            try:
                if deep_nmap:
                    ports, err = run_nmap_scan(ip)
                    if err:
                        self.task_queue.put(("ERROR", err))
                        return
                else:
                    ports = probe_host(ip)
                self.task_queue.put(("PROBE_DONE", (node["id"], ip, ports, mode_name)))
            except Exception as exc:
                self.task_queue.put(("ERROR", f"Probe failed: {exc}"))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_tasks(self):
        while not self.task_queue.empty():
            kind, payload = self.task_queue.get_nowait()
            self.busy = False
            self.status_msg = "READY"
            if kind == "SCAN_DONE":
                sel = self._selected_node()
                sel_id = sel["id"] if sel else None
                self.network = payload
                self._refresh_graph(preserve_id=sel_id)
                self._log(
                    f"SCAN DONE: {len(self.network['neighbors'])} hosts, "
                    f"{len(self.network.get('missing', []))} missing"
                )
            elif kind == "PROBE_DONE":
                node_id, ip, ports, mode_name = payload
                for n in self.nodes:
                    if n["id"] == node_id and n.get("host"):
                        host = n["host"]
                        update_host_metadata(host, ports=ports, persist=(self.use_history and not self.demo))
                        host["os_hint"] = infer_os_hint(host)
                        break
                self._log(f"{mode_name} {ip} COMPLETE: {len(ports)} open port(s)")
            elif kind == "ERROR":
                self._log(f"ERROR: {payload}")

    def _cycle_tag(self, target_tag=None):
        node = self._selected_node()
        if not node or not node.get("host") or node["kind"] == "MISSING":
            self._log("TAG: select a live host node")
            return
        host = node["host"]
        cur = host.get("tag", "NONE")
        if target_tag:
            new_tag = target_tag.upper()
            if new_tag not in NODE_TAGS:
                self._log(f"TAG: unknown tag '{new_tag}' (valid: {', '.join(NODE_TAGS)})")
                return
        else:
            idx = NODE_TAGS.index(cur) if cur in NODE_TAGS else 0
            new_tag = NODE_TAGS[(idx + 1) % len(NODE_TAGS)]
        update_host_metadata(host, tag=new_tag, persist=(self.use_history and not self.demo))
        node["tag"] = new_tag
        self._log(f"TAG {host['ip']} -> [{new_tag}]")

    def _toggle_bounce(self):
        node = self._selected_node()
        if not node or node["id"] == "LOCAL":
            return
        nid = node["id"]
        if nid in self.bounce_chain:
            self.bounce_chain.remove(nid)
            self._log(f"BOUNCE: removed {node['label']}")
        else:
            self.bounce_chain.append(nid)
            self._log(f"BOUNCE: added {node['label']} (hops={len(self.bounce_chain)})")

    def _handle_command(self, raw):
        cmd = raw.strip()
        if not cmd:
            return
        parts = cmd.split(None, 1)
        verb = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if verb in ("q", "quit", "exit"):
            raise StopIteration
        if verb == "scan":
            self._start_scan(sweep_all=(arg == "all"))
        elif verb == "probe":
            if arg:
                for i, n in enumerate(self.nodes):
                    if n["sub"] == arg or n["label"].lower() == arg.lower():
                        self.selected_idx = i
                        self._start_probe(n)
                        return
                self._log(f"PROBE: node '{arg}' not in map")
            else:
                self._start_probe()
        elif verb == "nmap":
            self._start_probe(deep_nmap=True)
        elif verb == "tag":
            self._cycle_tag(arg or None)
        elif verb == "note":
            node = self._selected_node()
            if node and node.get("host") and node["kind"] != "MISSING":
                update_host_metadata(node["host"], note=arg, persist=(self.use_history and not self.demo))
                self._log(f"NOTE updated for {node['sub']}")
        elif verb == "bounce":
            self._toggle_bounce()
        elif verb == "clear":
            self.bounce_chain.clear()
            self._log("BOUNCE: chain cleared")
        elif verb == "theme":
            if arg in ("hacknet", "yorha"):
                self.theme = arg
            else:
                self.theme = "yorha" if self.theme == "hacknet" else "hacknet"
            self._init_colors()
            self._log(f"THEME -> {self.theme.upper()}")
        elif verb == "help":
            self._log("CMDS: scan | probe [ip] | nmap | tag <t> | note <txt> | bounce | clear | theme | quit")
        else:
            self._log(f"UNKNOWN CMD: '{verb}' (type 'help')")

    def _node_color_pair(self, node):
        tag = node.get("tag", "NONE")
        if node["kind"] == "LOCAL":
            return 1
        if node["kind"] == "MISSING":
            return 4
        if tag == "TARGET":
            return 4
        if tag == "PWNED":
            return 3
        if tag == "WATCH":
            return 5
        if tag == "SAFE":
            return 1
        if node.get("history_state") == "NEW":
            return 1
        if node.get("history_state") == "RETURNED":
            return 5
        if node["status"] in ("ONLINE", "UPSTREAM"):
            return 3 if node["kind"] == "HOST" else 1
        if node["status"] in ("KNOWN", "LAB"):
            return 5 if node["kind"] == "HOST" else 1
        return 2

    def _draw_top_bar(self, max_x):
        neighbors = self.network["neighbors"]
        online = sum(1 for h in neighbors if h["status"] == "ONLINE")
        missing = len(self.network.get("missing", []))
        spinner = ("|", "/", "-", "\\")[self.frame % 4] if self.busy else "■"
        watch_str = f"WATCH:{self.watch_interval}s" if self.watch_interval else "MANUAL"
        demo_str = " [DEMO]" if self.demo else ""
        brand = "YoRHa // NETMAP" if self.theme == "yorha" else "NETMAP // HACKNET"
        left = f" {brand} v{VERSION}{demo_str} | {self.network['hostname']} | GW:{self.network['gateway']}"
        right = f"ON:{online} MISS:{missing} | {watch_str} | {spinner} {self.status_msg} "
        bar = left + (" " * max(1, max_x - len(left) - len(right))) + right
        _safe_addstr(self.stdscr, 0, 0, bar[:max_x].ljust(max_x), curses.color_pair(8) | curses.A_BOLD)

    def _draw_canvas(self, top_y, left_x, width, height):
        border_attr = curses.color_pair(6)
        title_attr = curses.color_pair(8 if self.theme == "yorha" else 1) | curses.A_BOLD
        title = " ■ TOPOLOGY MATRIX // YoRHa " if self.theme == "yorha" else " [ 2D NETMAP // TOPOLOGY MATRIX ] "
        _safe_addstr(self.stdscr, top_y, left_x, "┌─", border_attr)
        _safe_addstr(self.stdscr, top_y, left_x + 2, title[: max(0, width - 4)], title_attr)
        rem = max(0, width - 3 - len(title))
        _safe_addstr(self.stdscr, top_y, left_x + 2 + len(title), ("─" * rem) + "┐", border_attr)
        for row in range(1, height - 1):
            _safe_addstr(self.stdscr, top_y + row, left_x, "│", border_attr)
            _safe_addstr(self.stdscr, top_y + row, left_x + width - 1, "│", border_attr)
        _safe_addstr(self.stdscr, top_y + height - 1, left_x, "└" + "─" * max(0, width - 2) + "┘", border_attr)

        inner_w = max(4, width - 2)
        inner_h = max(4, height - 2)
        inner_x = left_x + 1
        inner_y = top_y + 1

        pos = compute_layout(self.nodes, self.edges, inner_w, inner_h, self.zoom, self.pan_x, self.pan_y)
        self.last_positions = {nid: (inner_x + x, inner_y + y) for nid, (x, y) in pos.items()}

        canvas = BrailleCanvas(inner_w, inner_h)
        selected = self._selected_node()
        sel_id = selected["id"] if selected else "LOCAL"
        active_route = self._find_route_edges(sel_id)
        active_set = set(active_route)

        # Subtle tactical coordinate grid & radar rings around LOCAL
        lx, ly = pos.get("LOCAL", (inner_w // 2, inner_h // 2))
        lpx, lpy = lx * 2 + 1, ly * 4 + 2
        for px in range(6, inner_w * 2 - 4, 18):
            for py in range(6, inner_h * 4 - 4, 16):
                canvas.set_px(px, py, 6)
        canvas.draw_circle(lpx, lpy, int(8 * self.zoom), 1 if self.theme == "hacknet" else 6)
        canvas.draw_circle(lpx, lpy, int(20 * self.zoom), 6)

        # Draw edges
        for src, dst, kind in self.edges:
            if src not in pos or dst not in pos:
                continue
            x0, y0 = pos[src]
            x1, y1 = pos[dst]
            is_active = (src, dst) in active_set
            cp = 1 if is_active else (4 if kind == "MISSING" else 6)
            canvas.draw_line(x0 * 2 + 1, y0 * 4 + 2, x1 * 2 + 1, y1 * 4 + 2, cp, dashed=(kind == "MISSING"))

        # Draw custom bounce chain links
        if self.bounce_chain:
            chain_ids = ["LOCAL"] + [nid for nid in self.bounce_chain if nid in pos]
            for a, b in zip(chain_ids, chain_ids[1:]):
                ax, ay = pos[a]
                bx, by = pos[b]
                canvas.draw_line(ax * 2 + 1, ay * 4 + 2, bx * 2 + 1, by * 4 + 2, 7, dashed=False)

        # Animated pulse traveling along route from LOCAL to selected node
        if active_route:
            seg_idx = (self.frame // 5) % len(active_route)
            t = ((self.frame % 5) + 0.5) / 5.0
            su, sv = active_route[seg_idx]
            if su in pos and sv in pos:
                ux, uy = pos[su]
                vx, vy = pos[sv]
                px = ux * 2 + 1 + (vx - ux) * 2 * t
                py = uy * 4 + 2 + (vy - uy) * 4 * t
                canvas.draw_circle(px, py, 2, 7 if self.theme == "yorha" else 2)

        # Render Braille dots (keep grid pair 6 unbolded for clean depth)
        for cx, cy, ch, cp in canvas.iter_cells():
            attr = curses.color_pair(cp)
            if cp in (1, 2, 7):
                attr |= curses.A_BOLD
            _safe_addstr(self.stdscr, inner_y + cy, inner_x + cx, ch, attr)

        # Render node glyphs & labels on top of Braille canvas
        pulse = (self.frame % 10) < 5
        for idx, node in enumerate(self.nodes):
            nid = node["id"]
            if nid not in pos:
                continue
            nx, ny = pos[nid]
            sx, sy = inner_x + nx, inner_y + ny
            is_sel = idx == self.selected_idx
            cp = self._node_color_pair(node)
            attr = curses.color_pair(cp) | curses.A_BOLD

            if node["kind"] == "LOCAL":
                glyph = "(◉)" if pulse else "(◎)"
            elif node["kind"] == "IFACE":
                glyph = "◆" if node["status"] == "UPSTREAM" else "◇"
            elif node["kind"] == "GATEWAY":
                glyph = "◈"
            elif node["kind"] == "MISSING":
                glyph = "◌"
            elif node.get("tag") == "TARGET":
                glyph = "◉" if pulse else "●"
            elif node.get("tag") == "PWNED":
                glyph = "◆"
            else:
                glyph = "●"

            if is_sel:
                sel_box_attr = curses.color_pair(8 if self.theme == "yorha" else 2) | curses.A_BOLD
                _safe_addstr(self.stdscr, sy, sx - 2, "[", sel_box_attr)
                _safe_addstr(
                    self.stdscr,
                    sy,
                    sx - (len(glyph) // 2),
                    glyph,
                    sel_box_attr if self.theme == "yorha" else (attr | curses.A_REVERSE),
                )
                _safe_addstr(self.stdscr, sy, sx + 2, "]", sel_box_attr)
            else:
                _safe_addstr(self.stdscr, sy, sx - (len(glyph) // 2), glyph, attr)

            if self.show_labels or is_sel or node["kind"] in ("LOCAL", "IFACE"):
                lbl = node["label"][:14]
                if node.get("history_state") == "NEW" and node["kind"] == "HOST":
                    lbl = f"*{lbl}"
                lx_pos = sx - len(lbl) // 2
                if is_sel and self.theme == "yorha":
                    label_attr = curses.color_pair(8) | curses.A_BOLD
                    _safe_addstr(self.stdscr, sy + 1, lx_pos - 1, f" {lbl} ", label_attr)
                else:
                    label_attr = curses.color_pair(2 if is_sel else cp)
                    if is_sel:
                        label_attr |= curses.A_BOLD
                    _safe_addstr(self.stdscr, sy + 1, lx_pos, lbl, label_attr)
                if (is_sel or node["kind"] in ("HOST", "GATEWAY")) and sy + 2 < inner_y + inner_h:
                    sub = node["sub"][:16]
                    sub_attr = curses.color_pair(2 if is_sel else 10)
                    _safe_addstr(self.stdscr, sy + 2, sx - len(sub) // 2, sub, sub_attr)

    def _draw_inspector(self, top_y, left_x, width, height):
        border_attr = curses.color_pair(6 if self.theme == "yorha" else 1)
        title_attr = curses.color_pair(8 if self.theme == "yorha" else 1) | curses.A_BOLD
        title = " ■ NODE INSPECTOR // UNIT " if self.theme == "yorha" else " [ NODE INSPECTOR ] "
        _safe_addstr(self.stdscr, top_y, left_x, "┌─", border_attr)
        _safe_addstr(self.stdscr, top_y, left_x + 2, title[: max(0, width - 4)], title_attr)
        rem = max(0, width - 3 - len(title))
        _safe_addstr(self.stdscr, top_y, left_x + 2 + len(title), ("─" * rem) + "┐", border_attr)
        for row in range(1, height - 1):
            _safe_addstr(self.stdscr, top_y + row, left_x, "│", border_attr)
            _safe_addstr(self.stdscr, top_y + row, left_x + width - 1, "│", border_attr)
        _safe_addstr(self.stdscr, top_y + height - 1, left_x, "└" + "─" * max(0, width - 2) + "┘", border_attr)

        iw = max(10, width - 4)
        ix = left_x + 2
        y = top_y + 1
        max_y = top_y + height - 1

        node = self._selected_node()
        if not node:
            _safe_addstr(self.stdscr, y, ix, "No node selected.", curses.color_pair(2))
            return

        cp = self._node_color_pair(node)
        hdr = f" {node['label']} [{node['kind']}] ".ljust(iw)
        if self.theme == "yorha":
            _safe_addstr(self.stdscr, y, ix, hdr[:iw], curses.color_pair(9) | curses.A_BOLD)
        else:
            _safe_addstr(self.stdscr, y, ix, f"{node['label']} [{node['kind']}]"[:iw], curses.color_pair(cp) | curses.A_BOLD)
        y += 1

        def draw_kv(key_txt, val_txt, val_pair=2, bold=False):
            nonlocal y
            if y >= max_y:
                return
            prefix = f"{key_txt:<7}: "
            _safe_addstr(self.stdscr, y, ix, prefix, curses.color_pair(10))
            v_attr = curses.color_pair(val_pair) | (curses.A_BOLD if bold else 0)
            _safe_addstr(self.stdscr, y, ix + len(prefix), str(val_txt)[: max(0, iw - len(prefix))], v_attr)
            y += 1

        draw_kv("ADDR", node["sub"], val_pair=2, bold=True)

        if node["kind"] == "LOCAL":
            draw_kv("GW", self.network["gateway"], val_pair=1)
            draw_kv("IFACES", len(self.network["interfaces"]), val_pair=2)
            y += 1
            for iface in self.network["interfaces"]:
                if y >= max_y:
                    break
                tag = "UP" if iface["name"] == self.network["default_interface"] else "LAB"
                _safe_addstr(self.stdscr, y, ix, f"◇ {iface['name']} [{tag}] {iface['network']}"[:iw], curses.color_pair(1))
                y += 1
        elif node["kind"] == "IFACE":
            iface = node["interface"]
            draw_kv("SUBNET", iface["network"], val_pair=1)
            hosts = self.network["groups"].get(iface["name"], {}).get("hosts", [])
            draw_kv("HOSTS", len(hosts), val_pair=2)
            y += 1
            for h in hosts:
                if y >= max_y:
                    break
                _safe_addstr(self.stdscr, y, ix, f"● {h['ip']:<15} {h['name']}"[:iw], curses.color_pair(3))
                y += 1
        else:
            host = node["host"]
            tag = host.get("tag", "NONE")
            hist = node.get("history_state", "PRESENT")
            draw_kv("STATUS", f"{node['status']} ({hist})", val_pair=cp)
            draw_kv("TAG", f"[{tag}]", val_pair=cp, bold=True)
            if host.get("hostname"):
                draw_kv("HOST", host["hostname"], val_pair=2)
            draw_kv("MAC", host.get("mac", "?"), val_pair=2)
            draw_kv("VENDOR", host.get("vendor", "Unknown"), val_pair=1)
            if host.get("os_hint"):
                draw_kv("OS", host["os_hint"], val_pair=1)
            if host.get("latency_ms") is not None:
                draw_kv("RTT", f"{host['latency_ms']:.2f} ms", val_pair=3)
            if host.get("seen_count") is not None:
                draw_kv("SEEN", f"x{host['seen_count']} ({host.get('first_seen', '')[:10]})", val_pair=10)
            if host.get("note"):
                draw_kv("NOTE", host["note"], val_pair=5)

            # Port probe section
            if y + 1 < max_y:
                y += 1
                sec_lbl = " ▪ OPEN PORTS / SERVICES ".ljust(iw) if self.theme == "yorha" else "─ OPEN PORTS / SERVICES ─"
                sec_attr = curses.color_pair(8 if self.theme == "yorha" else 1) | curses.A_BOLD
                _safe_addstr(self.stdscr, y, ix, sec_lbl[:iw], sec_attr)
                y += 1
                ports = host.get("ports", [])
                if not ports:
                    hint = "Press [p] Probe or [N] Nmap" if node["kind"] != "MISSING" else "Offline host"
                    _safe_addstr(self.stdscr, y, ix, hint[:iw], curses.color_pair(10))
                    y += 1
                else:
                    for p in ports:
                        if y >= max_y - (3 if self.bounce_chain else 0):
                            break
                        banner = f" {p['banner']}" if p.get("banner") else ""
                        line = f"{p['port']:<5}/tcp {p['service']}{banner}"
                        _safe_addstr(self.stdscr, y, ix, line[:iw], curses.color_pair(3))
                        y += 1

        # Bounce chain preview at bottom of inspector
        if self.bounce_chain and y + 2 < max_y:
            by = max_y - 2
            names = ["LOCAL"]
            lookup = {n["id"]: n["label"] for n in self.nodes}
            for nid in self.bounce_chain:
                if nid in lookup:
                    names.append(lookup[nid])
            b_lbl = " ▪ BOUNCE PATH ".ljust(iw) if self.theme == "yorha" else "─ BOUNCE PATH ─"
            _safe_addstr(self.stdscr, by - 1, ix, b_lbl[:iw], curses.color_pair(8 if self.theme == "yorha" else 7) | curses.A_BOLD)
            _safe_addstr(self.stdscr, by, ix, ("→".join(names))[:iw], curses.color_pair(7))

    def _draw_bottom_panel(self, max_y, max_x):
        log_h = 4
        start_y = max_y - log_h - 1
        _safe_addstr(self.stdscr, start_y, 0, "─" * max_x, curses.color_pair(6))

        recent = self.events[-(log_h - 1):]
        for idx, entry in enumerate(recent):
            if entry.startswith("[") and "]" in entry:
                ts_end = entry.index("]") + 1
                _safe_addstr(self.stdscr, start_y + 1 + idx, 1, entry[:ts_end], curses.color_pair(10))
                _safe_addstr(self.stdscr, start_y + 1 + idx, 1 + ts_end, entry[ts_end : max_x - 2], curses.color_pair(2))
            else:
                _safe_addstr(self.stdscr, start_y + 1 + idx, 1, entry[: max_x - 2], curses.color_pair(2))

        if self.cmd_mode == "CMD":
            prompt_line = f":{self.cmd_buf}"
            _safe_addstr(self.stdscr, max_y - 1, 0, prompt_line.ljust(max_x - 1)[: max_x - 1], curses.color_pair(9) | curses.A_BOLD)
        elif self.cmd_mode == "NOTE":
            prompt_line = f"NOTE> {self.cmd_buf}"
            _safe_addstr(self.stdscr, max_y - 1, 0, prompt_line.ljust(max_x - 1)[: max_x - 1], curses.color_pair(8) | curses.A_BOLD)
        else:
            keys = " [Tab/Click] Select  [p] Probe  [N] Nmap  [s] Scan  [S] FullSweep  [t] Tag  [b] Bounce  [T] Theme  [:] Cmd  [q] Quit"
            _safe_addstr(self.stdscr, max_y - 1, 0, keys[: max_x - 1].ljust(max_x - 1), curses.color_pair(9))

    def render(self):
        self.stdscr.erase()
        max_y, max_x = self.stdscr.getmaxyx()
        if max_x < 44 or max_y < 14:
            _safe_addstr(self.stdscr, 0, 0, f"Terminal too small ({max_x}x{max_y}). Resize larger.", curses.color_pair(4))
            self.stdscr.refresh()
            return

        self._draw_top_bar(max_x)
        body_y = 1
        body_h = max(6, max_y - 6)
        insp_w = max(28, min(42, int(max_x * 0.34)))
        map_w = max(20, max_x - insp_w)

        self._draw_canvas(body_y, 0, map_w, body_h)
        self._draw_inspector(body_y, map_w, insp_w, body_h)
        self._draw_bottom_panel(max_y, max_x)

        if self.cmd_mode == "CMD":
            try:
                curses.curs_set(1)
                self.stdscr.move(max_y - 1, min(max_x - 1, 1 + len(self.cmd_buf)))
            except curses.error:
                pass
        elif self.cmd_mode == "NOTE":
            try:
                curses.curs_set(1)
                self.stdscr.move(max_y - 1, min(max_x - 1, 6 + len(self.cmd_buf)))
            except curses.error:
                pass
        else:
            try:
                curses.curs_set(0)
            except curses.error:
                pass

        self.stdscr.refresh()

    def _handle_mouse(self):
        try:
            _, mx, my, _, bstate = curses.getmouse()
        except curses.error:
            return
        if not (bstate & (curses.BUTTON1_CLICKED | curses.BUTTON1_PRESSED | curses.BUTTON1_DOUBLE_CLICKED)):
            return
        best_idx = None
        best_d = 999.0
        for idx, node in enumerate(self.nodes):
            pos = self.last_positions.get(node["id"])
            if not pos:
                continue
            d = math.hypot(mx - pos[0], (my - pos[1]) * 2.0)
            if d < 5.5 and d < best_d:
                best_d = d
                best_idx = idx
        if best_idx is not None:
            self.selected_idx = best_idx

    def _handle_key(self, key):
        if key == -1:
            return
        if key == curses.KEY_MOUSE:
            self._handle_mouse()
            return

        if self.cmd_mode is not None:
            if key == 27:  # Esc
                self.cmd_mode = None
                self.cmd_buf = ""
            elif key in (10, 13, curses.KEY_ENTER):
                mode = self.cmd_mode
                text = self.cmd_buf
                self.cmd_mode = None
                self.cmd_buf = ""
                if mode == "CMD":
                    self._handle_command(text)
                elif mode == "NOTE":
                    node = self._selected_node()
                    if node and node.get("host") and node["kind"] != "MISSING":
                        update_host_metadata(node["host"], note=text, persist=(self.use_history and not self.demo))
                        self._log(f"NOTE updated for {node['sub']}")
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                self.cmd_buf = self.cmd_buf[:-1]
            elif 32 <= key <= 126:
                self.cmd_buf += chr(key)
            return

        if key in (ord("q"), ord("Q")):
            raise StopIteration
        elif key in (9, curses.KEY_RIGHT, curses.KEY_DOWN, ord("j"), ord("l")):
            if self.nodes:
                self.selected_idx = (self.selected_idx + 1) % len(self.nodes)
        elif key in (curses.KEY_BTAB, curses.KEY_LEFT, curses.KEY_UP, ord("k"), ord("h")):
            if self.nodes:
                self.selected_idx = (self.selected_idx - 1) % len(self.nodes)
        elif key in (ord("+"), ord("=")):
            self.zoom = min(2.2, self.zoom + 0.15)
        elif key in (ord("-"), ord("_")):
            self.zoom = max(0.55, self.zoom - 0.15)
        elif key == ord("c"):
            self.zoom = 1.0
            self.pan_x = 0.0
            self.pan_y = 0.0
        elif key == ord("p"):
            self._start_probe(deep_nmap=False)
        elif key == ord("N"):
            self._start_probe(deep_nmap=True)
        elif key == ord("s"):
            self._start_scan(sweep_all=False)
        elif key == ord("S"):
            self._start_scan(sweep_all=True)
        elif key == ord("t"):
            self._cycle_tag()
        elif key == ord("e"):
            node = self._selected_node()
            if node and node.get("host") and node["kind"] != "MISSING":
                self.cmd_mode = "NOTE"
                self.cmd_buf = node["host"].get("note", "")
        elif key == ord("b"):
            self._toggle_bounce()
        elif key == ord("B"):
            self.bounce_chain.clear()
            self._log("BOUNCE: chain cleared")
        elif key == ord("g"):
            self.show_missing = not self.show_missing
            sel = self._selected_node()
            self._refresh_graph(preserve_id=sel["id"] if sel else None)
            self._log(f"MISSING NODES: {'SHOWN' if self.show_missing else 'HIDDEN'}")
        elif key == ord("L"):
            self.show_labels = not self.show_labels
        elif key == ord("T"):
            self.theme = "yorha" if self.theme == "hacknet" else "hacknet"
            self._init_colors()
            self._log(f"THEME -> {self.theme.upper()}")
        elif key == ord("w"):
            self.watch_interval = 0 if self.watch_interval else 15
            self.last_watch_scan = time.monotonic()
            self._log(f"AUTO-WATCH -> {self.watch_interval}s" if self.watch_interval else "AUTO-WATCH OFF")
        elif key == ord(":"):
            self.cmd_mode = "CMD"
            self.cmd_buf = ""

    def loop(self):
        self._init_colors()
        self.stdscr.nodelay(True)
        self.stdscr.keypad(True)
        try:
            curses.mousemask(curses.ALL_MOUSE_EVENTS)
        except curses.error:
            pass

        while True:
            self._poll_tasks()
            if self.watch_interval and not self.busy:
                if time.monotonic() - self.last_watch_scan >= self.watch_interval:
                    self.last_watch_scan = time.monotonic()
                    self._start_scan()

            self.render()
            self.frame += 1

            try:
                key = self.stdscr.getch()
                self._handle_key(key)
            except StopIteration:
                break

            time.sleep(0.08)


def run_tui(network, theme="hacknet", use_history=True, watch_interval=0, demo=False):
    """Launch the interactive curses Hacknet NetMap TUI."""
    def _runner(stdscr):
        app = NetmapTUI(
            stdscr,
            network,
            theme=theme,
            use_history=use_history,
            watch_interval=watch_interval,
            demo=demo,
        )
        app.loop()

    curses.wrapper(_runner)
