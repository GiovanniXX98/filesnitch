"""Interactive Cairo + GTK4 live visualization of processes moving across folders and workspace boundaries."""

import math
import os
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import cairo
import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
gi.require_version("Graphene", "1.0")
from gi.repository import Gdk, GLib, Graphene, Gtk


def _short_folder_label(path: str, active_ws: str) -> str:
    if not path or path == "/":
        return "/"
    ws = active_ws.rstrip("/") if active_ws else ""
    if ws and path == ws:
        return f"★ {os.path.basename(ws) or ws} (Root WS)"
    if ws and path.startswith(ws + "/"):
        rel = path[len(ws) + 1:]
        if len(rel) > 26:
            rel = "…/" + os.path.basename(rel)
        return f"./{rel}"
    parts = [p for p in path.split("/") if p]
    if len(parts) <= 2:
        return path
    short = "/" + "/".join(parts[-2:])
    if len(short) > 28:
        short = "/…/" + parts[-1]
    return short


class FolderMovementCanvas(Gtk.Widget):
    """Custom Cairo + GTK4 GPU Texture canvas drawing Workspace boundary, Folder nodes, Process badges, and Movement arrows."""

    def __init__(self, on_folder_selected: Optional[Callable[[Optional[Dict[str, Any]]], None]] = None) -> None:
        super().__init__()
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.set_size_request(680, 460)

        self.on_folder_selected = on_folder_selected
        self.active_workspace: str = ""
        self.focus_banner_text: str = ""
        self.folder_nodes: Dict[str, Dict[str, Any]] = {}
        self.folder_edges: List[Dict[str, Any]] = []

        # Cached layout positions: folder -> (cx, cy, w, h)
        self._node_positions: Dict[str, Tuple[float, float, float, float]] = {}
        self.selected_folder: Optional[str] = None

        # Pan & Zoom state
        self.zoom: float = 1.0
        self.pan_x: float = 0.0
        self.pan_y: float = 0.0
        self._drag_start: Tuple[float, float] = (0.0, 0.0)

        # Click gesture
        click = Gtk.GestureClick.new()
        click.connect("pressed", self._on_click)
        self.add_controller(click)

        # Drag gesture for panning
        drag = Gtk.GestureDrag.new()
        drag.set_button(1)
        drag.connect("drag-begin", self._on_drag_begin)
        drag.connect("drag-update", self._on_drag_update)
        self.add_controller(drag)

        # Scroll controller for zoom
        scroll = Gtk.EventControllerScroll.new(Gtk.EventControllerScrollFlags.VERTICAL)
        scroll.connect("scroll", self._on_scroll)
        self.add_controller(scroll)

        # Gentle animation timer (2.5 Hz) to fade recent movement pulses cleanly
        GLib.timeout_add(400, self._tick_redraw)

    def _tick_redraw(self) -> bool:
        if self.get_mapped():
            self.queue_draw()
        return True

    def reset_view(self) -> None:
        self.zoom = 1.0
        self.pan_x = 0.0
        self.pan_y = 0.0
        self.queue_draw()

    def set_focus_banner(self, text: str) -> None:
        self.focus_banner_text = text
        self.queue_draw()

    def set_data(
        self,
        active_workspace: str,
        nodes: List[Dict[str, Any]],
        edges: List[Dict[str, Any]],
    ) -> None:
        self.active_workspace = active_workspace
        self.folder_nodes = {n["folder"]: n for n in nodes}
        self.folder_edges = list(edges)
        self.queue_draw()

    def apply_live_event(self, ev: Dict[str, Any], active_workspace: str) -> None:
        self.active_workspace = active_workspace
        now = ev.get("ts", time.time())
        src = ev.get("from_folder") or ""
        dst = ev.get("to_folder") or ""
        pid = str(ev.get("pid", ""))
        alert = ev.get("alert_level", "normal")

        for fpath in ([src, dst] if (src and src != dst) else [dst]):
            if not fpath:
                continue
            ws_norm = active_workspace.rstrip("/") if active_workspace else ""
            in_ws = bool(ws_norm and (fpath == ws_norm or fpath.startswith(ws_norm + "/")))
            node = self.folder_nodes.get(fpath)
            if not node:
                node = {
                    "folder": fpath,
                    "in_workspace": in_ws,
                    "hits": 0,
                    "last_ts": now,
                    "alert_level": "normal",
                    "active_procs": [],
                }
                self.folder_nodes[fpath] = node
            node["in_workspace"] = in_ws
            node["hits"] = int(node.get("hits", 0)) + 1
            node["last_ts"] = now
            if fpath == dst and alert in ("critical", "root", "warning", "blocked"):
                node["alert_level"] = alert

            # Upsert active process badge
            procs = [p for p in node.get("active_procs", []) if str(p.get("pid")) != pid]
            procs.insert(0, {
                "pid": ev.get("pid"),
                "comm": ev.get("comm", ""),
                "script": os.path.basename(ev["script"]) if ev.get("script") else "",
                "is_root": ev.get("is_root", False),
                "remote_ip": ev.get("remote_ip", ""),
                "ops": ev.get("ops", ""),
                "ts": now,
            })
            node["active_procs"] = procs[:6]

        if len(self.folder_nodes) > 36:
            oldest = min(self.folder_nodes, key=lambda k: self.folder_nodes[k].get("last_ts", 0))
            if oldest != self.selected_folder:
                self.folder_nodes.pop(oldest, None)

        if src and dst and src != dst:
            found_edge = None
            for e in self.folder_edges:
                if e.get("src") == src and e.get("dst") == dst:
                    found_edge = e
                    break
            if not found_edge:
                found_edge = {
                    "src": src,
                    "dst": dst,
                    "count": 0,
                    "last_ts": now,
                    "last_comm": ev.get("comm", ""),
                    "last_pid": ev.get("pid", 0),
                    "alert_level": alert,
                }
                self.folder_edges.append(found_edge)
            found_edge["count"] = int(found_edge.get("count", 0)) + 1
            found_edge["last_ts"] = now
            found_edge["last_comm"] = ev.get("comm", "")
            found_edge["last_pid"] = ev.get("pid", 0)
            if alert in ("critical", "root", "warning", "blocked"):
                found_edge["alert_level"] = alert
            if len(self.folder_edges) > 90:
                self.folder_edges.sort(key=lambda x: x.get("last_ts", 0), reverse=True)
                self.folder_edges = self.folder_edges[:90]

        self.queue_draw()

    # ------------------------------------------------------------------
    # Interaction handlers
    # ------------------------------------------------------------------
    def _screen_to_world(self, sx: float, sy: float, w: float, h: float) -> Tuple[float, float]:
        wx = (sx - w / 2.0 - self.pan_x) / self.zoom + w / 2.0
        wy = (sy - h / 2.0 - self.pan_y) / self.zoom + h / 2.0
        return wx, wy

    def _on_click(self, gesture: Gtk.GestureClick, n_press: int, x: float, y: float) -> None:
        w = float(self.get_width())
        h = float(self.get_height())
        wx, wy = self._screen_to_world(x, y, w, h)

        hit_folder = None
        for folder, (cx, cy, nw, nh) in self._node_positions.items():
            if (cx - nw / 2.0) <= wx <= (cx + nw / 2.0) and (cy - nh / 2.0) <= wy <= (cy + nh / 2.0):
                hit_folder = folder
                break

        self.selected_folder = hit_folder
        if self.on_folder_selected:
            self.on_folder_selected(self.folder_nodes.get(hit_folder) if hit_folder else None)
        self.queue_draw()

    def _on_drag_begin(self, gesture: Gtk.GestureDrag, start_x: float, start_y: float) -> None:
        self._drag_start = (self.pan_x, self.pan_y)

    def _on_drag_update(self, gesture: Gtk.GestureDrag, offset_x: float, offset_y: float) -> None:
        if abs(offset_x) > 4 or abs(offset_y) > 4:
            self.pan_x = self._drag_start[0] + offset_x
            self.pan_y = self._drag_start[1] + offset_y
            self.queue_draw()

    def _on_scroll(self, ctrl: Gtk.EventControllerScroll, dx: float, dy: float) -> bool:
        factor = 1.12 if dy < 0 else 0.89
        self.zoom = max(0.55, min(2.4, self.zoom * factor))
        self.queue_draw()
        return True

    # ------------------------------------------------------------------
    # Cairo rendering
    # ------------------------------------------------------------------
    def _rounded_rect(self, cr: cairo.Context, x: float, y: float, w: float, h: float, r: float) -> None:
        cr.new_sub_path()
        cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        cr.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
        cr.close_path()

    def _color_for_alert(self, alert: str, in_ws: bool) -> Tuple[float, float, float]:
        if alert in ("blocked", "critical"):
            return (0.94, 0.27, 0.27)  # Red
        if alert == "root":
            return (0.75, 0.35, 0.96)  # Violet/Root
        if alert == "warning" or not in_ws:
            return (0.96, 0.62, 0.05)  # Amber (Outside Workspace)
        return (0.08, 0.74, 0.52)      # Emerald (Inside Workspace)

    def _compute_layout(self, width: float, height: float) -> Tuple[Tuple[float, float, float, float], Tuple[float, float, float, float]]:
        """Arrange Inside-Workspace folders on the left zone and External folders on the right zone."""
        self._node_positions.clear()
        pad = 18.0
        split_x = width * 0.50
        ws_box = (pad, 44.0, split_x - pad * 1.5, max(240.0, height - 62.0))
        ext_box = (split_x + pad * 0.5, 44.0, width - split_x - pad * 1.5, max(240.0, height - 62.0))

        nodes_recent = sorted(
            self.folder_nodes.values(),
            key=lambda n: n.get("last_ts", 0),
            reverse=True,
        )
        # Keep top 12 active nodes per zone, then sort stably by folder path so cards NEVER jump around!
        ws_nodes = sorted(
            [n for n in nodes_recent if n.get("in_workspace")][:12],
            key=lambda n: n["folder"],
        )
        ext_nodes = sorted(
            [n for n in nodes_recent if not n.get("in_workspace")][:12],
            key=lambda n: n["folder"],
        )

        def place_grid(group: List[Dict[str, Any]], box: Tuple[float, float, float, float]) -> None:
            if not group:
                return
            bx, by, bw, bh = box
            inner_y = by + 38.0
            inner_h = max(120.0, bh - 48.0)
            cols = 2 if (len(group) > 4 and bw >= 330) else 1
            rows = max(1, math.ceil(len(group) / cols))
            cell_w = (bw - 24.0) / cols
            cell_h = min(92.0, max(62.0, inner_h / rows))
            node_w = min(225.0, max(145.0, cell_w - 14.0))
            node_h = min(74.0, cell_h - 10.0)

            for idx, n in enumerate(group):
                r = idx // cols
                c = idx % cols
                cx = bx + 12.0 + c * cell_w + cell_w / 2.0
                cy = inner_y + r * cell_h + cell_h / 2.0
                self._node_positions[n["folder"]] = (cx, cy, node_w, node_h)

        place_grid(ws_nodes[:12], ws_box)
        place_grid(ext_nodes[:12], ext_box)
        return ws_box, ext_box

    def do_snapshot(self, snapshot: Gtk.Snapshot) -> None:
        width = self.get_width()
        height = self.get_height()
        if width <= 2 or height <= 2:
            return
        scale = max(1, int(self.get_scale_factor()))
        px_w = width * scale
        px_h = height * scale

        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, px_w, px_h)
        surface.set_device_scale(float(scale), float(scale))
        cr = cairo.Context(surface)
        self._render_scene(cr, width, height)
        surface.flush()

        mem_fmt = (
            Gdk.MemoryFormat.B8G8R8A8_PREMULTIPLIED
            if sys.byteorder == "little"
            else Gdk.MemoryFormat.A8R8G8B8_PREMULTIPLIED
        )
        gbytes = GLib.Bytes.new(bytes(surface.get_data()))
        texture = Gdk.MemoryTexture.new(px_w, px_h, mem_fmt, gbytes, surface.get_stride())
        rect = Graphene.Rect().init(0.0, 0.0, float(width), float(height))
        snapshot.append_texture(texture, rect)

    def _render_scene(self, cr: cairo.Context, width: int, height: int) -> None:
        w = float(width)
        h = float(height)
        now = time.time()

        # Deep dark radar background
        cr.set_source_rgb(0.06, 0.08, 0.11)
        cr.paint()

        # Subtle dot grid
        cr.set_source_rgba(0.25, 0.32, 0.42, 0.18)
        step = 28
        for gx in range(14, width, step):
            for gy in range(14, height, step):
                cr.arc(gx, gy, 1.0, 0, 2 * math.pi)
                cr.fill()

        cr.save()
        cr.translate(w / 2.0 + self.pan_x, h / 2.0 + self.pan_y)
        cr.scale(self.zoom, self.zoom)
        cr.translate(-w / 2.0, -h / 2.0)

        ws_box, ext_box = self._compute_layout(w, h)

        # Draw Workspace Boundary Zone (Left)
        wx, wy, ww, wh = ws_box
        self._rounded_rect(cr, wx, wy, ww, wh, 12.0)
        cr.set_source_rgba(0.06, 0.36, 0.27, 0.14)
        cr.fill_preserve()
        cr.set_line_width(1.6)
        cr.set_dash([7.0, 4.0])
        cr.set_source_rgba(0.10, 0.78, 0.55, 0.65)
        cr.stroke()
        cr.set_dash([])

        cr.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
        cr.set_font_size(12.0)
        cr.set_source_rgba(0.25, 0.92, 0.68, 0.95)
        ws_title = f"🛡️ WORKSPACE PROTETTO: {self.active_workspace or '(Non impostato)'}"
        if len(ws_title) > 58:
            ws_title = ws_title[:27] + "…" + ws_title[-28:]
        cr.move_to(wx + 14.0, wy + 23.0)
        cr.show_text(ws_title)

        # Draw External System / Outside Folders Zone (Right)
        ex, ey, ew, eh = ext_box
        self._rounded_rect(cr, ex, ey, ew, eh, 12.0)
        cr.set_source_rgba(0.38, 0.20, 0.06, 0.11)
        cr.fill_preserve()
        cr.set_line_width(1.4)
        cr.set_dash([5.0, 5.0])
        cr.set_source_rgba(0.95, 0.60, 0.12, 0.50)
        cr.stroke()
        cr.set_dash([])

        cr.set_source_rgba(0.98, 0.74, 0.28, 0.95)
        cr.move_to(ex + 14.0, ey + 23.0)
        cr.show_text("🌐 CARTELLE ESTERNE AL WORKSPACE (/etc, /root, /tmp, ~)")

        # Draw directional movement arrows (Folder A -> Folder B)
        for edge in self.folder_edges:
            src_pos = self._node_positions.get(edge.get("src", ""))
            dst_pos = self._node_positions.get(edge.get("dst", ""))
            if not src_pos or not dst_pos:
                continue
            sx, sy, _, _ = src_pos
            dx, dy, dw, dh = dst_pos
            age = max(0.0, now - float(edge.get("last_ts", 0)))
            freshness = max(0.22, 1.0 - min(1.0, age / 25.0))

            r, g, b = self._color_for_alert(edge.get("alert_level", "normal"), False)
            if (
                edge.get("alert_level") == "normal"
                and self.folder_nodes.get(edge["src"], {}).get("in_workspace")
                and self.folder_nodes.get(edge["dst"], {}).get("in_workspace")
            ):
                r, g, b = (0.15, 0.85, 0.62)

            # Curved Bezier arrow
            mx = (sx + dx) / 2.0
            my = (sy + dy) / 2.0 - 26.0
            angle = math.atan2(dy - my, dx - mx)
            end_x = dx - math.cos(angle) * (dw * 0.44)
            end_y = dy - math.sin(angle) * (dh * 0.48)

            cr.set_line_width(2.6 if age < 4.0 else 1.6)
            cr.set_source_rgba(r, g, b, freshness)
            cr.move_to(sx, sy)
            cr.curve_to(mx, my, mx, my, end_x, end_y)
            cr.stroke()

            # Arrowhead
            ah_len = 9.5
            cr.move_to(end_x, end_y)
            cr.line_to(
                end_x - ah_len * math.cos(angle - 0.42),
                end_y - ah_len * math.sin(angle - 0.42),
            )
            cr.line_to(
                end_x - ah_len * math.cos(angle + 0.42),
                end_y - ah_len * math.sin(angle + 0.42),
            )
            cr.close_path()
            cr.fill()

            # Moving process tag on recent transitions
            if age < 14.0 and edge.get("last_comm"):
                lbl = f"{edge['last_comm']} ({edge.get('count', 1)}x)"
                cr.set_font_size(10.0)
                ext = cr.text_extents(lbl)
                lx = mx - ext.width / 2.0 - 5.0
                ly = my - 9.0
                self._rounded_rect(cr, lx, ly, ext.width + 10.0, 16.0, 5.0)
                cr.set_source_rgba(0.08, 0.10, 0.15, 0.90)
                cr.fill_preserve()
                cr.set_line_width(1.0)
                cr.set_source_rgba(r, g, b, 0.85)
                cr.stroke()
                cr.set_source_rgba(0.95, 0.97, 1.0, 0.95)
                cr.move_to(lx + 5.0, ly + 11.5)
                cr.show_text(lbl)

        # Draw Folder Cards & Active Process Badges
        for folder, (cx, cy, nw, nh) in self._node_positions.items():
            node = self.folder_nodes.get(folder, {})
            in_ws = bool(node.get("in_workspace"))
            alert = node.get("alert_level", "normal")
            age = max(0.0, now - float(node.get("last_ts", 0)))
            is_sel = (folder == self.selected_folder)
            r, g, b = self._color_for_alert(alert, in_ws)

            nx = cx - nw / 2.0
            ny = cy - nh / 2.0

            # Outer pulse if recently touched (<2.5s)
            if age < 2.5 or is_sel:
                self._rounded_rect(cr, nx - 3.5, ny - 3.5, nw + 7.0, nh + 7.0, 11.0)
                cr.set_source_rgba(r, g, b, 0.42 if is_sel else 0.25)
                cr.fill()

            # Card fill & border
            self._rounded_rect(cr, nx, ny, nw, nh, 8.0)
            cr.set_source_rgba(0.11, 0.14, 0.19, 0.95)
            cr.fill_preserve()
            cr.set_line_width(2.3 if is_sel else 1.4)
            cr.set_source_rgba(1.0, 1.0, 1.0, 0.95) if is_sel else cr.set_source_rgba(r, g, b, 0.82)
            cr.stroke()

            # Top accent bar
            cr.save()
            self._rounded_rect(cr, nx, ny, nw, nh, 8.0)
            cr.clip()
            cr.rectangle(nx, ny, 5.0, nh)
            cr.set_source_rgba(r, g, b, 0.95)
            cr.fill()
            cr.restore()

            # Folder title
            cr.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
            cr.set_font_size(11.0)
            cr.set_source_rgba(0.95, 0.97, 1.0, 0.98)
            title = _short_folder_label(folder, self.active_workspace)
            cr.move_to(nx + 11.0, ny + 18.0)
            cr.show_text(title)

            # Hit counter pill
            cr.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
            cr.set_font_size(9.5)
            cr.set_source_rgba(0.66, 0.73, 0.83, 0.90)
            hits_txt = f"{node.get('hits', 1)} ev"
            hext = cr.text_extents(hits_txt)
            cr.move_to(nx + nw - hext.width - 8.0, ny + 17.5)
            cr.show_text(hits_txt)

            # Process badges currently visiting this folder
            procs = node.get("active_procs") or []
            px = nx + 10.0
            py = ny + 26.0
            for p in procs[:2]:
                p_name = p.get("comm", "proc")
                if p.get("script"):
                    p_name = f"{p_name}:{p['script'][:10]}"
                if p.get("remote_ip"):
                    p_name = f"🌐{p_name}"
                elif p.get("is_root"):
                    p_name = f"⚡{p_name}"
                if len(p_name) > 15:
                    p_name = p_name[:14] + "…"

                cr.set_font_size(9.5)
                pext = cr.text_extents(p_name)
                bw = pext.width + 10.0
                if px + bw > nx + nw - 6.0:
                    break
                self._rounded_rect(cr, px, py, bw, 17.0, 4.5)
                if p.get("remote_ip"):
                    cr.set_source_rgba(0.85, 0.20, 0.25, 0.35)
                elif p.get("is_root"):
                    cr.set_source_rgba(0.65, 0.25, 0.90, 0.35)
                else:
                    cr.set_source_rgba(0.18, 0.26, 0.36, 0.85)
                cr.fill()
                cr.set_source_rgba(0.92, 0.96, 1.0, 0.95)
                cr.move_to(px + 5.0, py + 12.0)
                cr.show_text(p_name)
                px += bw + 5.0

            # Full path subtitle truncated
            cr.set_font_size(8.8)
            cr.set_source_rgba(0.54, 0.62, 0.72, 0.85)
            sub = folder if len(folder) <= 32 else ("…" + folder[-31:])
            cr.move_to(nx + 11.0, ny + nh - 8.0)
            cr.show_text(sub)

        if not self._node_positions:
            cr.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
            cr.set_font_size(13.0)
            cr.set_source_rgba(0.68, 0.75, 0.85, 0.85)
            msg = "In ascolto dei movimenti dei processi nelle cartelle monitorate..."
            ext = cr.text_extents(msg)
            cr.move_to(w / 2.0 - ext.width / 2.0, h / 2.0)
            cr.show_text(msg)

        cr.restore()

        # Top Legend / Active Process Focus Banner (screen space)
        cr.select_font_face("Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD if self.focus_banner_text else cairo.FONT_WEIGHT_NORMAL)
        cr.set_font_size(11.0 if self.focus_banner_text else 10.5)
        if self.focus_banner_text:
            cr.set_source_rgba(0.08, 0.28, 0.45, 0.94)
            cr.rectangle(0, 0, w, 34)
            cr.fill()
            cr.set_source_rgba(0.38, 0.85, 1.0, 0.98)
            cr.move_to(14.0, 21.5)
            cr.show_text(self.focus_banner_text)
        else:
            legend = "Vista Globale (Tutti i processi)  |  🟢 Nel Workspace   🟠 Fuori Workspace   🟣 Root (⚡)   🔴 IP Esterno (🌐)  |  Seleziona un'app a sinistra per isolarla"
            cr.set_source_rgba(0.06, 0.08, 0.12, 0.86)
            cr.rectangle(0, 0, w, 32)
            cr.fill()
            cr.set_source_rgba(0.82, 0.88, 0.95, 0.92)
            cr.move_to(14.0, 20.0)
            cr.show_text(legend)
