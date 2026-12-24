"""Main Native GTK4 + Libadwaita Desktop Window for FileSnitch."""

import collections
import datetime
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
from gi.repository import Adw, Gdk, Gio, GLib, Gtk, Pango

from ..config import SOCKET_PATH, get_default_config
from .graph_canvas import FolderMovementCanvas
from .prompt_dialog import GatekeeperPromptDialog

APP_CSS = """
.badge-kernel {
    background-color: rgba(16, 185, 129, 0.22);
    color: #34d399;
    border: 1px solid rgba(16, 185, 129, 0.55);
    border-radius: 999px;
    padding: 4px 12px;
    font-weight: bold;
}
.badge-user {
    background-color: rgba(245, 158, 11, 0.20);
    color: #fbbf24;
    border: 1px solid rgba(245, 158, 11, 0.55);
    border-radius: 999px;
    padding: 4px 12px;
    font-weight: bold;
}
.kpi-card {
    background-color: rgba(255, 255, 255, 0.04);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 10px;
    padding: 8px 14px;
}
.workspace-bar {
    background-color: rgba(16, 185, 129, 0.07);
    border-bottom: 1px solid rgba(255, 255, 255, 0.09);
    padding: 8px 14px;
}
.row-critical {
    background-color: rgba(239, 68, 68, 0.14);
}
.row-root {
    background-color: rgba(168, 85, 247, 0.13);
}
.row-warning {
    background-color: rgba(245, 158, 11, 0.12);
}
"""


class FileSnitchWindow(Adw.ApplicationWindow):
    """Native GTK4 Desktop Dashboard showing live process folder trails, script lineage, external IPs, and root rules."""

    def __init__(self, app: Adw.Application) -> None:
        super().__init__(application=app)
        self.set_title("FileSnitch — Monitor Processi, Cartelle & Gatekeeper Root")
        self.set_default_size(1340, 840)

        self._sock: Optional[socket.socket] = None
        self._sock_lock = threading.Lock()
        self._closing = False
        self._paused_stream = False

        self.daemon_status: Dict[str, Any] = {}
        self.cfg: Dict[str, Any] = get_default_config()
        self.active_processes: Dict[int, Dict[str, Any]] = {}
        self.events_log: Deque[Dict[str, Any]] = collections.deque(maxlen=400)
        self.saved_rules: List[Dict[str, Any]] = []

        # Prompt dialog queue
        self._active_dialog: Optional[GatekeeperPromptDialog] = None
        self._prompt_queue: Deque[Dict[str, Any]] = collections.deque()
        self._dialogs_by_req: Dict[int, GatekeeperPromptDialog] = {}

        # Active filters & Process Focus
        self._event_filter_mode: str = "all"
        self._event_search_query: str = ""
        self._proc_search_query: str = ""
        self._app_picker_query: str = ""
        self._selected_pid: int = 0
        self._updating_toggles = False

        self.running_apps: List[Dict[str, Any]] = []
        self.focus_state: Dict[str, Any] = {"mode": "none", "target": "", "include_children": True}
        self.last_focus_snapshot: Optional[Dict[str, Any]] = None

        self._install_css()
        self._build_ui()

        self.connect("close-request", self._on_close_request)
        threading.Thread(target=self._ipc_connection_loop, name="UISocketLoop", daemon=True).start()
        GLib.timeout_add(5000, self._periodic_refresh_apps)

    def _install_css(self) -> None:
        provider = Gtk.CssProvider()
        provider.load_from_data(APP_CSS.encode("utf-8"))
        display = Gdk.Display.get_default()
        if display:
            Gtk.StyleContext.add_provider_for_display(
                display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
            )

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.set_content(root_box)

        # 1. HeaderBar with ViewSwitcher & Kernel Gatekeeper Status/Elevation Button
        header = Adw.HeaderBar()
        root_box.append(header)

        self.mode_badge = Gtk.Label(label="⏳ Connessione demone...")
        self.mode_badge.add_css_class("badge-user")
        header.pack_start(self.mode_badge)

        self.btn_elevate = Gtk.Button(label="🛡️ Attiva Gatekeeper Root (fanotify)")
        self.btn_elevate.add_css_class("suggested-action")
        self.btn_elevate.set_tooltip_text(
            "Avvia il demone FileSnitch con privilegi Root (tramite Polkit/pkexec) "
            "per mettere in pausa nel kernel le esecuzioni che escono dal workspace, usano root o provengono da IP esterni."
        )
        self.btn_elevate.connect("clicked", self._on_activate_root_clicked)
        header.pack_start(self.btn_elevate)

        self.btn_stop_root = Gtk.Button(label="🛑 Disattiva Root")
        self.btn_stop_root.add_css_class("destructive-action")
        self.btn_stop_root.set_visible(False)
        self.btn_stop_root.set_tooltip_text("Ferma subito il sensore kernel Root e torna in modalità osservazione utente.")
        self.btn_stop_root.connect("clicked", self._on_deactivate_root_clicked)
        header.pack_start(self.btn_stop_root)

        self.view_stack = Adw.ViewStack()
        switcher = Adw.ViewSwitcher()
        switcher.set_stack(self.view_stack)
        switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)

        btn_clear = Gtk.Button(icon_name="edit-clear-all-symbolic")
        btn_clear.set_tooltip_text("Pulisci grafo e cronologia eventi")
        btn_clear.connect("clicked", lambda *_: self._send_cmd({"cmd": "clear_graph"}))
        header.pack_end(btn_clear)

        self.btn_pause = Gtk.ToggleButton(label="⏸ Pausa UI")
        self.btn_pause.connect("toggled", self._on_pause_toggled)
        header.pack_end(self.btn_pause)

        # 2. Workspace & Gatekeeper Policy Bar
        ws_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        ws_bar.add_css_class("workspace-bar")
        root_box.append(ws_bar)

        lbl_ws = Gtk.Label(label="📂 Workspace Attivo:")
        lbl_ws.set_markup("<b>📂 Workspace Attivo:</b>")
        ws_bar.append(lbl_ws)

        self.ws_entry = Gtk.Entry()
        self.ws_entry.set_hexpand(True)
        self.ws_entry.set_placeholder_text("/home/giovanni/Scrivania/APP/app9")
        self.ws_entry.set_text(self.cfg.get("active_workspace", ""))
        self.ws_entry.connect("activate", self._on_apply_workspace)
        ws_bar.append(self.ws_entry)

        btn_pick_ws = Gtk.Button(label="Sfoglia…")
        btn_pick_ws.connect("clicked", self._on_pick_workspace_folder)
        ws_bar.append(btn_pick_ws)

        btn_apply_ws = Gtk.Button(label="Imposta")
        btn_apply_ws.connect("clicked", self._on_apply_workspace)
        ws_bar.append(btn_apply_ws)

        ws_bar.append(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL))

        self.chk_ws_guard = Gtk.CheckButton(label="Chiedi uscita Workspace")
        self.chk_ws_guard.set_active(True)
        self.chk_ws_guard.connect("toggled", self._on_guard_toggled)
        ws_bar.append(self.chk_ws_guard)

        self.chk_ip_guard = Gtk.CheckButton(label="Chiedi Script IP Esterno")
        self.chk_ip_guard.set_active(True)
        self.chk_ip_guard.connect("toggled", self._on_guard_toggled)
        ws_bar.append(self.chk_ip_guard)

        self.chk_root_guard = Gtk.CheckButton(label="Chiedi Privilegi Root")
        self.chk_root_guard.set_active(True)
        self.chk_root_guard.connect("toggled", self._on_guard_toggled)
        ws_bar.append(self.chk_root_guard)

        btn_demo = Gtk.Button(label="🧪 Test Spostamento")
        btn_demo.set_tooltip_text(
            "Esegue uno script di prova innocuo che si muove tra sottocartelle del workspace "
            "e tenta di leggere un file di test in /tmp fuori dal workspace."
        )
        btn_demo.connect("clicked", self._on_run_demo_movement)
        ws_bar.append(btn_demo)

        # 2b. Wayland-safe Inline Gatekeeper Prompt Revealer (no popup windows = zero GNOME Shell stack crashes!)
        self.prompt_revealer = Gtk.Revealer()
        self.prompt_revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
        self.prompt_revealer.set_reveal_child(False)
        root_box.append(self.prompt_revealer)

        # 3. KPI Metrics Strip
        kpi_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        kpi_bar.set_margin_top(8)
        kpi_bar.set_margin_bottom(6)
        kpi_bar.set_margin_start(14)
        kpi_bar.set_margin_end(14)
        root_box.append(kpi_bar)

        self.lbl_kpi_events = self._make_kpi_card(kpi_bar, "Eventi Cartelle", "0")
        self.lbl_kpi_moves = self._make_kpi_card(kpi_bar, "Salti tra Cartelle", "0")
        self.lbl_kpi_procs = self._make_kpi_card(kpi_bar, "Processi Monitorati", "0")
        self.lbl_kpi_prompts = self._make_kpi_card(kpi_bar, "Richieste Permesso", "0")
        self.lbl_kpi_blocked = self._make_kpi_card(kpi_bar, "Operazioni Bloccate", "0")

        # 4. Main ViewStack (4 Native Pages)
        self.view_stack.set_vexpand(True)
        root_box.append(self.view_stack)

        self._build_tab_graph()
        self._build_tab_processes()
        self._build_tab_events()
        self._build_tab_rules()

    def _make_kpi_card(self, parent: Gtk.Box, title: str, initial: str) -> Gtk.Label:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        box.set_hexpand(True)
        box.add_css_class("kpi-card")
        t = Gtk.Label(label=title, xalign=0.0)
        t.add_css_class("dim-label")
        v = Gtk.Label(xalign=0.0)
        v.set_markup(f"<span size='large' weight='bold'>{initial}</span>")
        box.append(t)
        box.append(v)
        parent.append(box)
        return v

    # ------------------------------------------------------------------
    # Tab 1: Interactive Folder Movement Map + Left Process Selector
    # ------------------------------------------------------------------
    def _build_tab_graph(self) -> None:
        outer_paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        outer_paned.set_position(265)
        outer_paned.set_wide_handle(True)

        # Left Panel: Process / Application Selector ("Seleziona processo -> vedi quali cartelle usa")
        left_picker = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        left_picker.set_margin_top(10)
        left_picker.set_margin_bottom(10)
        left_picker.set_margin_start(10)
        left_picker.set_margin_end(8)
        left_picker.set_size_request(245, -1)

        hdr_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        lbl_pick = Gtk.Label(xalign=0.0, hexpand=True)
        lbl_pick.set_markup("<b>🎯 Seleziona Processo</b>")
        btn_refresh_apps = Gtk.Button(icon_name="view-refresh-symbolic")
        btn_refresh_apps.set_tooltip_text("Aggiorna elenco processi attivi")
        btn_refresh_apps.connect("clicked", lambda *_: self._send_cmd({"cmd": "list_apps"}))
        hdr_row.append(lbl_pick)
        hdr_row.append(btn_refresh_apps)
        left_picker.append(hdr_row)

        self.btn_all_procs = Gtk.Button(label="🌐 Tutti i Processi (Globale)")
        self.btn_all_procs.connect("clicked", self._on_reset_process_focus)
        left_picker.append(self.btn_all_procs)

        self.app_search = Gtk.SearchEntry()
        self.app_search.set_placeholder_text("Cerca (es. antigravity, agy)...")
        self.app_search.connect("search-changed", self._on_app_picker_search)
        left_picker.append(self.app_search)

        self.chk_include_children = Gtk.CheckButton(label="Includi processi figli / AI")
        self.chk_include_children.set_active(True)
        self.chk_include_children.set_tooltip_text(
            "Se attivo, selezionando es. antigravity-ide o agy include anche tutti gli script, terminali e sottoprocessi avviati da esso."
        )
        self.chk_include_children.connect("toggled", self._on_include_children_toggled)
        left_picker.append(self.chk_include_children)

        app_scroll = Gtk.ScrolledWindow(vexpand=True)
        self.apps_listbox = Gtk.ListBox()
        self.apps_listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.apps_listbox.connect("row-activated", self._on_app_picker_activated)
        self.apps_listbox.connect("row-selected", self._on_app_picker_selected)
        app_scroll.set_child(self.apps_listbox)
        left_picker.append(app_scroll)

        # Inner Paned: Center Cairo Canvas + Right Folder & File Inspector
        inner_paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        inner_paned.set_position(730)
        inner_paned.set_wide_handle(True)

        canvas_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.graph_canvas = FolderMovementCanvas(on_folder_selected=self._on_canvas_folder_clicked)
        canvas_box.append(self.graph_canvas)

        # Right inspector sidebar
        side = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        side.set_margin_top(10)
        side.set_margin_bottom(10)
        side.set_margin_start(12)
        side.set_margin_end(12)
        side.set_size_request(330, -1)

        top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        lbl_insp = Gtk.Label(xalign=0.0, hexpand=True)
        lbl_insp.set_markup("<b>🔍 Cartelle &amp; File Usati</b>")
        btn_reset_zoom = Gtk.Button(label="Centra Mappa")
        btn_reset_zoom.connect("clicked", lambda *_: self.graph_canvas.reset_view())
        top_row.append(lbl_insp)
        top_row.append(btn_reset_zoom)
        side.append(top_row)

        scroll = Gtk.ScrolledWindow(vexpand=True)
        self.folder_inspector_label = Gtk.Label(
            label="👈 Seleziona un processo a sinistra (es. antigravity-ide o agy) per vedere tutte le cartelle e i file che sta usando!\n\n"
                  "Oppure clicca su una cartella nella mappa per ispezionarla.",
            xalign=0.0,
            yalign=0.0,
            wrap=True,
            selectable=True,
        )
        self.folder_inspector_label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        scroll.set_child(self.folder_inspector_label)
        side.append(scroll)

        inner_paned.set_start_child(canvas_box)
        inner_paned.set_end_child(side)

        outer_paned.set_start_child(left_picker)
        outer_paned.set_end_child(inner_paned)

        page = self.view_stack.add_titled(outer_paned, "map", "Mappa Cartelle")
        page.set_icon_name("network-workgroup-symbolic")

    # ------------------------------------------------------------------
    # Tab 2: Processes, Scripts & X-th Lineage Table
    # ------------------------------------------------------------------
    def _build_tab_processes(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(10)
        box.set_margin_bottom(10)
        box.set_margin_start(14)
        box.set_margin_end(14)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.proc_search = Gtk.SearchEntry()
        self.proc_search.set_hexpand(True)
        self.proc_search.set_placeholder_text(
            "Filtra per programma, script (.py/.sh), cartella workspace, utente root o indirizzo IP..."
        )
        self.proc_search.connect("search-changed", self._on_proc_search_changed)
        toolbar.append(self.proc_search)

        btn_focus_map = Gtk.Button(label="🗺️ Vedi Cartelle sulla Mappa")
        btn_focus_map.add_css_class("suggested-action")
        btn_focus_map.connect("clicked", self._on_focus_selected_pid_on_map)
        toolbar.append(btn_focus_map)

        btn_kill_term = Gtk.Button(label="Termina Processo (SIGTERM)")
        btn_kill_term.connect("clicked", lambda *_: self._kill_selected_process("SIGTERM"))
        toolbar.append(btn_kill_term)

        btn_kill_force = Gtk.Button(label="Uccidi Subito (SIGKILL)")
        btn_kill_force.add_css_class("destructive-action")
        btn_kill_force.connect("clicked", lambda *_: self._kill_selected_process("SIGKILL"))
        toolbar.append(btn_kill_force)
        box.append(toolbar)

        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        paned.set_position(450)
        paned.set_vexpand(True)
        box.append(paned)

        scroll_list = Gtk.ScrolledWindow(vexpand=True)
        self.proc_listbox = Gtk.ListBox()
        self.proc_listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.proc_listbox.connect("row-selected", self._on_proc_row_selected)
        scroll_list.set_child(self.proc_listbox)
        paned.set_start_child(scroll_list)

        detail_scroll = Gtk.ScrolledWindow()
        self.proc_detail_label = Gtk.Label(
            label="Seleziona un processo sopra per ispezionare l'intera catena di esecuzione (#1 → #2 → #x script), workspace, diritti, capabilities e socket di rete.",
            xalign=0.0,
            yalign=0.0,
            wrap=True,
            selectable=True,
        )
        self.proc_detail_label.set_margin_top(8)
        self.proc_detail_label.set_margin_start(8)
        self.proc_detail_label.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        detail_scroll.set_child(self.proc_detail_label)
        paned.set_end_child(detail_scroll)

        page = self.view_stack.add_titled(box, "procs", "Processi & Script (x°)")
        page.set_icon_name("utilities-system-monitor-symbolic")

    # ------------------------------------------------------------------
    # Tab 3: Live Folder Movement Event Stream
    # ------------------------------------------------------------------
    def _build_tab_events(self) -> None:
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_margin_top(10)
        box.set_margin_bottom(10)
        box.set_margin_start(14)
        box.set_margin_end(14)

        filter_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.ev_search = Gtk.SearchEntry()
        self.ev_search.set_hexpand(True)
        self.ev_search.set_placeholder_text("Cerca percorso file, cartella, script, PID o IP...")
        self.ev_search.connect("search-changed", self._on_ev_search_changed)
        filter_bar.append(self.ev_search)

        filter_modes = [
            ("all", "Tutti"),
            ("moves", "Solo Salti Cartella"),
            ("outside_ws", "Fuori Workspace"),
            ("root", "Privilegi Root"),
            ("ext_ip", "IP Esterno"),
            ("blocked", "Bloccati"),
        ]
        first_btn: Optional[Gtk.ToggleButton] = None
        for fkey, flabel in filter_modes:
            tb = Gtk.ToggleButton(label=flabel)
            if first_btn is None:
                first_btn = tb
                tb.set_active(True)
            else:
                tb.set_group(first_btn)
            tb.connect("toggled", self._on_ev_filter_toggled, fkey)
            filter_bar.append(tb)

        box.append(filter_bar)

        scroll = Gtk.ScrolledWindow(vexpand=True)
        self.events_listbox = Gtk.ListBox()
        self.events_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        scroll.set_child(self.events_listbox)
        box.append(scroll)

        page = self.view_stack.add_titled(box, "events", "Flusso Movimenti")
        page.set_icon_name("view-list-symbolic")

    # ------------------------------------------------------------------
    # Tab 4: Saved Rules & Monitored Folders Configuration
    # ------------------------------------------------------------------
    def _build_tab_rules(self) -> None:
        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        paned.set_position(760)
        paned.set_margin_top(10)
        paned.set_margin_bottom(10)
        paned.set_margin_start(14)
        paned.set_margin_end(14)

        # Left: Saved Persistent & Session Rules
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        left.set_margin_end(10)
        lbl_r = Gtk.Label(xalign=0.0)
        lbl_r.set_markup(
            "<b>🛡️ Regole &amp; Permessi Salvati</b>  "
            "<span size='small'>(I servizi/comandi root approvati con 'Sempre' non vengono più richiesti)</span>"
        )
        left.append(lbl_r)

        r_scroll = Gtk.ScrolledWindow(vexpand=True)
        self.rules_listbox = Gtk.ListBox()
        self.rules_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        r_scroll.set_child(self.rules_listbox)
        left.append(r_scroll)

        # Quick manual rule creator
        add_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.manual_exe_entry = Gtk.Entry(hexpand=True)
        self.manual_exe_entry.set_placeholder_text("Aggiungi binario/servizio Root fidato (es. /usr/sbin/ufw)")
        btn_add_trusted = Gtk.Button(label="Autorizza Sempre (Root)")
        btn_add_trusted.connect("clicked", self._on_add_manual_root_rule)
        add_box.append(self.manual_exe_entry)
        add_box.append(btn_add_trusted)
        left.append(add_box)

        # Right: Monitored Paths & Timeout Default
        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        right.set_margin_start(10)
        lbl_p = Gtk.Label(xalign=0.0)
        lbl_p.set_markup("<b>📁 Cartelle Monitorate di Default</b>  <span size='small'>(una per riga)</span>")
        right.append(lbl_p)

        p_scroll = Gtk.ScrolledWindow()
        p_scroll.set_size_request(-1, 180)
        self.paths_textview = Gtk.TextView()
        self.paths_textview.set_monospace(True)
        p_scroll.set_child(self.paths_textview)
        right.append(p_scroll)

        lbl_n = Gtk.Label(xalign=0.0)
        lbl_n.set_markup("<b>🔇 Filtri Anti-Rumore</b>  <span size='small'>(esclude cache browser/sistema)</span>")
        right.append(lbl_n)

        n_scroll = Gtk.ScrolledWindow(vexpand=True)
        self.noise_textview = Gtk.TextView()
        self.noise_textview.set_monospace(True)
        n_scroll.set_child(self.noise_textview)
        right.append(n_scroll)

        btn_save_paths = Gtk.Button(label="💾 Salva Cartelle e Filtri")
        btn_save_paths.add_css_class("suggested-action")
        btn_save_paths.connect("clicked", self._on_save_paths_clicked)
        right.append(btn_save_paths)

        paned.set_start_child(left)
        paned.set_end_child(right)

        page = self.view_stack.add_titled(paned, "rules", "Regole & Cartelle")
        page.set_icon_name("security-high-symbolic")

    # ------------------------------------------------------------------
    # Daemon IPC Client & Auto-Spawn / Root Upgrade
    # ------------------------------------------------------------------
    def _ensure_local_user_daemon(self) -> None:
        if os.path.exists(SOCKET_PATH):
            return
        proj_root = Path(__file__).resolve().parent.parent.parent
        subprocess.Popen(
            [sys.executable, "-m", "filesnitch_app.daemon"],
            cwd=str(proj_root),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(15):
            if os.path.exists(SOCKET_PATH):
                break
            time.sleep(0.15)

    def _ipc_connection_loop(self) -> None:
        while not self._closing:
            self._ensure_local_user_daemon()
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(SOCKET_PATH)
                with self._sock_lock:
                    self._sock = s
                self._send_cmd({"cmd": "register_ui", "ui_pid": os.getpid()})
                self._send_cmd({"cmd": "list_apps"})

                buf = b""
                while not self._closing:
                    chunk = s.recv(32768)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if not line.strip():
                            continue
                        try:
                            msg = json.loads(line.decode("utf-8", errors="replace"))
                        except json.JSONDecodeError:
                            continue
                        GLib.idle_add(self._on_daemon_message, msg)
            except OSError:
                pass
            finally:
                with self._sock_lock:
                    if self._sock:
                        try:
                            self._sock.close()
                        except OSError:
                            pass
                        self._sock = None
            if not self._closing:
                time.sleep(0.6)

    def _send_cmd(self, payload: Dict[str, Any]) -> None:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._sock_lock:
            s = self._sock
            if not s:
                return
            try:
                s.sendall(raw)
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Daemon Message Dispatch (runs on GTK main thread via GLib.idle_add)
    # ------------------------------------------------------------------
    def _on_daemon_message(self, msg: Dict[str, Any]) -> bool:
        mtype = msg.get("type")
        if mtype == "snapshot":
            self._apply_status(msg.get("status") or {})
            ws = self.cfg.get("active_workspace", "")
            if self.focus_state.get("mode", "none") == "none":
                self.last_focus_snapshot = None
                self.graph_canvas.set_focus_banner("")
                self.graph_canvas.set_data(
                    ws,
                    msg.get("folder_nodes") or [],
                    msg.get("folder_edges") or [],
                )
            self.active_processes = {int(p["pid"]): p for p in (msg.get("active_processes") or [])}
            self.events_log.clear()
            for ev in msg.get("recent_events") or []:
                self.events_log.append(ev)
            self.saved_rules = msg.get("rules") or []

            self._refresh_processes_list()
            self._refresh_events_list()
            self._refresh_rules_list()
            self._send_cmd({"cmd": "list_apps"})

            for p in msg.get("pending_prompts") or []:
                self._enqueue_prompt(p)

        elif mtype == "apps_list":
            self.running_apps = msg.get("apps") or []
            self._refresh_apps_picker()

        elif mtype == "focus_snapshot":
            self._apply_focus_snapshot(msg)

        elif mtype == "focus_event":
            ev = msg.get("event") or {}
            if not self._paused_stream and self.focus_state.get("mode", "none") != "none":
                self.graph_canvas.apply_live_event(ev, self.cfg.get("active_workspace", ""))

        elif mtype == "daemon_status":
            self._apply_status(msg.get("status") or {})

        elif mtype == "event":
            ev = msg.get("event") or {}
            if not self._paused_stream:
                self.events_log.append(ev)
                pid = int(ev.get("pid", 0))
                if pid > 0:
                    self.active_processes[pid] = {
                        "pid": pid,
                        "comm": ev.get("comm", ""),
                        "exe": ev.get("exe", ""),
                        "script": ev.get("script", ""),
                        "cmdline": ev.get("cmdline", ""),
                        "cwd": ev.get("cwd", ""),
                        "current_folder": ev.get("to_folder", ""),
                        "prev_folder": ev.get("from_folder", ""),
                        "last_target": ev.get("target_path", ""),
                        "last_ops": ev.get("ops", ""),
                        "user": ev.get("user", ""),
                        "uid": ev.get("uid", -1),
                        "euid": ev.get("euid", -1),
                        "is_root": ev.get("is_root", False),
                        "caps": ev.get("caps", []),
                        "chain_depth": ev.get("chain_depth", 1),
                        "lineage": ev.get("lineage", ""),
                        "in_workspace": ev.get("in_workspace", False),
                        "target_in_workspace": ev.get("target_in_workspace", True),
                        "remote_ip": ev.get("remote_ip", ""),
                        "remote_port": ev.get("remote_port", 0),
                        "remote_scope": ev.get("remote_scope", "local"),
                        "alert_level": ev.get("alert_level", "normal"),
                        "last_ts": ev.get("ts", time.time()),
                    }
                if self.focus_state.get("mode", "none") == "none":
                    self.graph_canvas.apply_live_event(ev, self.cfg.get("active_workspace", ""))
                self._prepend_event_row(ev)
                self._refresh_kpis_from_live(ev)
                if self.view_stack.get_visible_child_name() == "procs":
                    self._refresh_processes_list()

        elif mtype == "perm_prompt":
            p = msg.get("prompt")
            if p:
                self._enqueue_prompt(p)

        elif mtype == "prompt_resolved":
            req_id = int(msg.get("req_id", 0))
            dlg = self._dialogs_by_req.pop(req_id, None)
            if dlg:
                dlg.mark_externally_resolved()
                if dlg is self._active_dialog:
                    self._active_dialog = None
                    self.prompt_revealer.set_reveal_child(False)
                    self.prompt_revealer.set_child(None)
                    self._show_next_queued_prompt()

        elif mtype == "rules_updated":
            self.saved_rules = msg.get("rules") or []
            self._refresh_rules_list()

        return False

    def _apply_status(self, status: Dict[str, Any]) -> None:
        self.daemon_status = status
        is_root = bool(status.get("is_root"))
        perm_ok = bool(status.get("kernel_perm_enabled"))
        proto_ver = int(status.get("protocol_version", 1))

        self.mode_badge.remove_css_class("badge-user")
        self.mode_badge.remove_css_class("badge-kernel")
        if is_root and proto_ver < 2:
            self.mode_badge.set_text("🟠 DEMONE ROOT V1 DISARMATO (Clicca 'Aggiorna Root Sicuro' per versione v2)")
            self.mode_badge.add_css_class("badge-user")
            self.btn_elevate.set_label("🔄 Aggiorna Root Sicuro (v2)")
            self.btn_elevate.set_visible(True)
            self.btn_stop_root.set_visible(False)
        elif is_root and perm_ok:
            self.mode_badge.set_text("🟢 GATEKEEPER KERNEL v2 ATTIVO (Root + fanotify EXEC)")
            self.mode_badge.add_css_class("badge-kernel")
            self.btn_elevate.set_visible(False)
            self.btn_stop_root.set_visible(True)
        elif is_root:
            self.mode_badge.set_text("🟢 KERNEL MONITOR v2 ATTIVO (Root)")
            self.mode_badge.add_css_class("badge-kernel")
            self.btn_elevate.set_visible(False)
            self.btn_stop_root.set_visible(True)
        else:
            self.mode_badge.set_text("🟡 OSSERVAZIONE UTENTE (Sicura — Clicca 'Attiva Gatekeeper Root' per blocco esecuzioni)")
            self.mode_badge.add_css_class("badge-user")
            self.btn_elevate.set_label("🛡️ Attiva Gatekeeper Root (fanotify)")
            self.btn_elevate.set_visible(True)
            self.btn_stop_root.set_visible(False)

        cfg = status.get("config")
        if isinstance(cfg, dict):
            self.cfg.update(cfg)
            self._updating_toggles = True
            self.ws_entry.set_text(self.cfg.get("active_workspace", ""))
            self.chk_ws_guard.set_active(bool(self.cfg.get("workspace_guard_enabled", True)))
            self.chk_ip_guard.set_active(bool(self.cfg.get("external_ip_guard_enabled", True)))
            self.chk_root_guard.set_active(bool(self.cfg.get("root_guard_enabled", True)))
            self.paths_textview.get_buffer().set_text("\n".join(self.cfg.get("monitored_paths") or []))
            self.noise_textview.get_buffer().set_text("\n".join(self.cfg.get("noise_patterns") or []))
            self._updating_toggles = False

        st = status.get("stats") or {}
        self.lbl_kpi_events.set_markup(f"<span size='large' weight='bold'>{st.get('total_events', 0)}</span>")
        self.lbl_kpi_moves.set_markup(f"<span size='large' weight='bold'>{st.get('folder_moves', 0)}</span>")
        self.lbl_kpi_procs.set_markup(f"<span size='large' weight='bold'>{len(self.active_processes)}</span>")
        self.lbl_kpi_prompts.set_markup(f"<span size='large' weight='bold'>{st.get('prompts_shown', 0)}</span>")
        self.lbl_kpi_blocked.set_markup(f"<span size='large' weight='bold' foreground='#f87171'>{st.get('blocked_count', 0)}</span>")

    def _refresh_kpis_from_live(self, ev: Dict[str, Any]) -> None:
        st = self.daemon_status.setdefault("stats", {})
        st["total_events"] = int(st.get("total_events", 0)) + 1
        if ev.get("moved"):
            st["folder_moves"] = int(st.get("folder_moves", 0)) + 1
        self.lbl_kpi_events.set_markup(f"<span size='large' weight='bold'>{st['total_events']}</span>")
        self.lbl_kpi_moves.set_markup(f"<span size='large' weight='bold'>{st.get('folder_moves', 0)}</span>")
        self.lbl_kpi_procs.set_markup(f"<span size='large' weight='bold'>{len(self.active_processes)}</span>")

    # ------------------------------------------------------------------
    # Gatekeeper Prompt Queue Management
    # ------------------------------------------------------------------
    def _enqueue_prompt(self, prompt: Dict[str, Any]) -> None:
        req_id = int(prompt.get("req_id", 0))
        if req_id in self._dialogs_by_req or any(int(q.get("req_id", 0)) == req_id for q in self._prompt_queue):
            return
        st = self.daemon_status.setdefault("stats", {})
        st["prompts_shown"] = int(st.get("prompts_shown", 0)) + 1
        self.lbl_kpi_prompts.set_markup(f"<span size='large' weight='bold'>{st['prompts_shown']}</span>")

        if self._active_dialog is None:
            self._present_prompt_dialog(prompt)
        else:
            self._prompt_queue.append(prompt)

    def _present_prompt_dialog(self, prompt: Dict[str, Any]) -> None:
        req_id = int(prompt["req_id"])
        panel = GatekeeperPromptDialog(prompt, on_decide=self._on_prompt_user_decision)
        self._active_dialog = panel
        self._dialogs_by_req[req_id] = panel
        self.prompt_revealer.set_child(panel)
        self.prompt_revealer.set_reveal_child(True)

    def _show_next_queued_prompt(self) -> None:
        while self._prompt_queue:
            nxt = self._prompt_queue.popleft()
            if time.time() - float(nxt.get("created_ts", 0)) < float(nxt.get("timeout_sec", 15)):
                self._present_prompt_dialog(nxt)
                return
        self.prompt_revealer.set_reveal_child(False)
        self.prompt_revealer.set_child(None)

    def _on_prompt_user_decision(self, req_id: int, decision: str, duration: str, scope: str) -> None:
        self._dialogs_by_req.pop(req_id, None)
        self._active_dialog = None
        self.prompt_revealer.set_reveal_child(False)
        self.prompt_revealer.set_child(None)
        if decision == "DENY":
            st = self.daemon_status.setdefault("stats", {})
            st["blocked_count"] = int(st.get("blocked_count", 0)) + 1
            self.lbl_kpi_blocked.set_markup(
                f"<span size='large' weight='bold' foreground='#f87171'>{st['blocked_count']}</span>"
            )
        self._send_cmd({
            "cmd": "decide_prompt",
            "req_id": req_id,
            "decision": decision,
            "duration": duration,
            "scope": scope,
        })
        self._show_next_queued_prompt()

    # ------------------------------------------------------------------
    # UI List Renderers
    # ------------------------------------------------------------------
    def _clear_listbox(self, lb: Gtk.ListBox) -> None:
        while True:
            row = lb.get_first_child()
            if row is None:
                break
            lb.remove(row)

    def _on_canvas_folder_clicked(self, node: Optional[Dict[str, Any]]) -> None:
        if not node:
            if self.last_focus_snapshot and self.focus_state.get("mode", "none") != "none":
                self._render_focus_summary_text(self.last_focus_snapshot)
            else:
                self.folder_inspector_label.set_text(
                    "👈 Seleziona un processo a sinistra (es. antigravity-ide o agy) per vedere tutte le cartelle che usa,\n"
                    "oppure clicca su una cartella nella mappa."
                )
            return
        folder = node.get("folder", "")
        in_ws = "🟢 SÌ (Dentro Workspace)" if node.get("in_workspace") else "🟠 NO (Esterna al Workspace)"
        lines = [
            f"📁 Cartella: {folder}",
            f"🛡️ Stato Confine: {in_ws}",
            f"📊 Riferimenti / Accessi: {node.get('hits', 0)}",
            "",
            "⚙️ Processi / Script in questa Cartella:",
        ]
        for p in node.get("active_procs") or []:
            tag = " [⚡ROOT]" if p.get("is_root") else ""
            if p.get("remote_ip"):
                tag += f" [🌐 {p['remote_ip']}]"
            scr = f" → script: {p['script']}" if p.get("script") else ""
            lines.append(f"  • PID {p.get('pid')} {p.get('comm')}{scr} ({p.get('ops')}){tag}")

        open_files = node.get("files") or []
        if open_files:
            lines.append("")
            lines.append(f"📄 File Usati / Aperti in questa Cartella ({len(open_files)}):")
            for fp in open_files[:20]:
                lines.append(f"  • {os.path.basename(fp) or fp}")

        lines.append("")
        lines.append("🔀 Ultimi Movimenti registrati da/verso qui:")
        count = 0
        for ev in reversed(self.events_log):
            if ev.get("to_folder") == folder or ev.get("from_folder") == folder:
                t_str = datetime.datetime.fromtimestamp(ev.get("ts", time.time())).strftime("%H:%M:%S")
                lines.append(
                    f"  [{t_str}] #{ev.get('chain_depth')}° {ev.get('comm')}({ev.get('pid')}): "
                    f"{os.path.basename(ev.get('from_folder', '')) or '/'} ➔ "
                    f"{os.path.basename(ev.get('to_folder', '')) or '/'} ({ev.get('ops')})"
                )
                count += 1
                if count >= 10:
                    break
        self.folder_inspector_label.set_text("\n".join(lines))

    # ------------------------------------------------------------------
    # Process Picker & Per-Process Folder Inspection
    # ------------------------------------------------------------------
    def _periodic_refresh_apps(self) -> bool:
        if not self._closing and self.view_stack.get_visible_child_name() == "map":
            self._send_cmd({"cmd": "list_apps"})
        return not self._closing

    def _refresh_apps_picker(self) -> None:
        self._updating_toggles = True
        self._clear_listbox(self.apps_listbox)
        q = self._app_picker_query.lower().strip()
        cur_mode = self.focus_state.get("mode", "none")
        cur_target = str(self.focus_state.get("target", ""))

        for app in self.running_apps:
            name = app.get("name", "")
            scr = app.get("sample_script", "")
            hay = f"{name} {app.get('comm', '')} {scr} {app.get('user', '')}".lower()
            if q and q not in hay:
                continue

            row = Gtk.ListBoxRow()
            row._app_name = name  # type: ignore[attr-defined]

            vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            vbox.set_margin_top(4)
            vbox.set_margin_bottom(4)
            vbox.set_margin_start(6)
            vbox.set_margin_end(6)

            badge = "🟢" if app.get("in_workspace") else ("⚡" if app.get("is_root") else "🔹")
            l1 = Gtk.Label(xalign=0.0, ellipsize=Pango.EllipsizeMode.END)
            l1.set_markup(
                f"{badge} <b>{GLib.markup_escape_text(name)}</b> "
                f"<span size='small'>({app.get('count', 1)})</span>"
            )
            sub_parts = [app.get("user", "")]
            if scr:
                sub_parts.append(scr)
            l2 = Gtk.Label(label=" • ".join(p for p in sub_parts if p), xalign=0.0, ellipsize=Pango.EllipsizeMode.END)
            l2.add_css_class("dim-label")

            vbox.append(l1)
            vbox.append(l2)
            row.set_child(vbox)
            self.apps_listbox.append(row)

            if cur_mode == "comm" and cur_target.lower() == name.lower():
                self.apps_listbox.select_row(row)

        self._updating_toggles = False

    def _on_app_picker_search(self, entry: Gtk.SearchEntry) -> None:
        self._app_picker_query = entry.get_text()
        self._refresh_apps_picker()

    def _on_app_picker_selected(self, _lb: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]) -> None:
        if self._updating_toggles or row is None:
            return
        app_name = getattr(row, "_app_name", "")
        if app_name:
            self._activate_process_focus("comm", app_name)

    def _on_app_picker_activated(self, _lb: Gtk.ListBox, row: Gtk.ListBoxRow) -> None:
        app_name = getattr(row, "_app_name", "")
        if app_name:
            self._activate_process_focus("comm", app_name)

    def _on_include_children_toggled(self, *_: Any) -> None:
        if self._updating_toggles:
            return
        inc = self.chk_include_children.get_active()
        self.focus_state["include_children"] = inc
        if self.focus_state.get("mode", "none") != "none":
            self._send_cmd({
                "cmd": "set_process_focus",
                "mode": self.focus_state["mode"],
                "target": self.focus_state["target"],
                "include_children": inc,
            })

    def _on_reset_process_focus(self, *_: Any) -> None:
        self._updating_toggles = True
        self.apps_listbox.unselect_all()
        self._updating_toggles = False
        self.focus_state = {"mode": "none", "target": "", "include_children": self.chk_include_children.get_active()}
        self.last_focus_snapshot = None
        self.graph_canvas.set_focus_banner("")
        self.folder_inspector_label.set_text(
            "Vista Globale ripristinata (tutti i processi).\n"
            "Seleziona un processo a sinistra per isolare solo le cartelle che usa."
        )
        self._send_cmd({"cmd": "set_process_focus", "mode": "none", "target": ""})

    def _on_focus_selected_pid_on_map(self, *_: Any) -> None:
        if self._selected_pid > 1:
            self._updating_toggles = True
            self.apps_listbox.unselect_all()
            self._updating_toggles = False
            self._activate_process_focus("pid", str(self._selected_pid))
            self.view_stack.set_visible_child_name("map")

    def _activate_process_focus(self, mode: str, target: str) -> None:
        inc = self.chk_include_children.get_active()
        self.focus_state = {"mode": mode, "target": target, "include_children": inc}
        self.graph_canvas.selected_folder = None
        self._send_cmd({
            "cmd": "set_process_focus",
            "mode": mode,
            "target": target,
            "include_children": inc,
        })

    def _apply_focus_snapshot(self, snap: Dict[str, Any]) -> None:
        self.last_focus_snapshot = snap
        f = snap.get("focus") or {}
        self.focus_state = dict(f)
        target = f.get("target", "")
        mode = f.get("mode", "comm")
        inc = bool(f.get("include_children", True))
        mcount = int(snap.get("matched_count", 0))
        nodes = snap.get("folder_nodes") or []
        edges = snap.get("folder_edges") or []

        child_lbl = " + processi figli" if inc else " (solo processo diretto)"
        prefix = f"PID {target}" if mode == "pid" else target
        self.graph_canvas.set_focus_banner(
            f"🎯 FOCUS PROCESSO: {prefix}{child_lbl}  •  {mcount} processi attivi  •  {len(nodes)} cartelle usate  (Clicca 'Tutti i Processi' a sinistra per uscire)"
        )
        self.graph_canvas.set_data(self.cfg.get("active_workspace", ""), nodes, edges)
        self._render_focus_summary_text(snap)

    def _render_focus_summary_text(self, snap: Dict[str, Any]) -> None:
        f = snap.get("focus") or {}
        target = f.get("target", "")
        inc = bool(f.get("include_children", True))
        used = snap.get("used_folders") or []
        mprocs = snap.get("matched_processes") or []

        ws_folders = [u for u in used if u.get("in_workspace")]
        ext_folders = [u for u in used if not u.get("in_workspace")]

        lines = [
            f"🎯 PROCESSO SELEZIONATO: {target}",
            f"🔗 Sottoprocessi inclusi: {'SÌ' if inc else 'NO'} ({len(mprocs)} PID totali)",
            f"📁 Totale Cartelle Usate: {len(used)}  (🟢 {len(ws_folders)} nel Workspace, 🟠 {len(ext_folders)} esterne)",
            "",
        ]

        if ws_folders:
            lines.append("🟢 CARTELLE USATE NEL WORKSPACE:")
            for u in ws_folders:
                lines.append(f"  📂 {u['folder']}")
                for fp in (u.get("files") or [])[:5]:
                    lines.append(f"      📄 {os.path.basename(fp)}")
            lines.append("")

        if ext_folders:
            lines.append("🟠 CARTELLE USATE FUORI DAL WORKSPACE:")
            for u in ext_folders[:25]:
                lines.append(f"  📂 {u['folder']}")
                for fp in (u.get("files") or [])[:4]:
                    lines.append(f"      📄 {os.path.basename(fp)}")
            lines.append("")

        if mprocs:
            lines.append("⚙️ PROCESSI / SCRIPT INCLUSI:")
            for mp in mprocs[:18]:
                scr = f" [{os.path.basename(mp['script'])}]" if mp.get("script") else ""
                lines.append(f"  • PID {mp['pid']} {mp['comm']}{scr} (CWD: {mp.get('cwd') or '-'})")

        self.folder_inspector_label.set_text("\n".join(lines))

    def _refresh_processes_list(self) -> None:
        self._clear_listbox(self.proc_listbox)
        q = self._proc_search_query.lower().strip()
        procs = sorted(self.active_processes.values(), key=lambda x: x.get("last_ts", 0), reverse=True)

        for p in procs[:100]:
            hay = f"{p.get('comm')} {p.get('script')} {p.get('cmdline')} {p.get('current_folder')} {p.get('user')} {p.get('remote_ip')}".lower()
            if q and q not in hay:
                continue

            row = Gtk.ListBoxRow()
            row._pid = int(p["pid"])  # type: ignore[attr-defined]
            alert = p.get("alert_level", "normal")
            if alert in ("critical", "blocked"):
                row.add_css_class("row-critical")
            elif alert == "root" or p.get("is_root"):
                row.add_css_class("row-root")
            elif alert == "warning":
                row.add_css_class("row-warning")

            hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            hbox.set_margin_top(6)
            hbox.set_margin_bottom(6)
            hbox.set_margin_start(10)
            hbox.set_margin_end(10)

            scr_badge = f"  📜 {p['script']}" if p.get("script") else ""
            ip_badge = f"  🌐 {p['remote_ip']}:{p.get('remote_port')}" if p.get("remote_ip") else ""
            root_badge = "⚡ ROOT" if p.get("is_root") else f"👤 {p.get('user')}"
            ws_badge = "🟢 WS" if p.get("in_workspace") else "🟠 EXT"

            vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            vbox.set_hexpand(True)

            top_lbl = Gtk.Label(xalign=0.0)
            top_txt = (
                f"[{p.get('chain_depth', 1)}° nella catena]  PID {p['pid']} — {p.get('comm')}"
                f"{scr_badge}   |   {root_badge}   |   {ws_badge}{ip_badge}"
            )
            top_lbl.set_markup(f"<b>{GLib.markup_escape_text(top_txt)}</b>")

            sub_lbl = Gtk.Label(xalign=0.0, ellipsize=Pango.EllipsizeMode.MIDDLE)
            sub_lbl.add_css_class("dim-label")
            sub_lbl.set_text(
                f"Catena: {p.get('lineage')}   |   Cartella: {p.get('prev_folder')} ➔ {p.get('current_folder')} ({p.get('last_ops')})"
            )

            vbox.append(top_lbl)
            vbox.append(sub_lbl)
            hbox.append(vbox)
            row.set_child(hbox)
            self.proc_listbox.append(row)

    def _on_proc_row_selected(self, lb: Gtk.ListBox, row: Optional[Gtk.ListBoxRow]) -> None:
        if not row:
            return
        pid = getattr(row, "_pid", 0)
        self._selected_pid = pid
        p = self.active_processes.get(pid)
        if not p:
            return
        caps_txt = ", ".join(p.get("caps") or []) or "Nessuna capability speciale"
        ip_txt = f"{p['remote_ip']}:{p.get('remote_port')} ({p.get('remote_scope')})" if p.get("remote_ip") else "Nessuno (processo locale)"
        detail = (
            f"PID: {p['pid']}   |   Livello Catena (x-esimo programma): #{p.get('chain_depth', 1)}°\n"
            f"Eseguibile: {p.get('exe') or p.get('comm')}\n"
            f"Script Rilevato: {p.get('script') or 'Nessuno'}\n"
            f"Riga di Comando: {p.get('cmdline')}\n"
            f"Catena Completa (Lineage): {p.get('lineage')}\n"
            f"Workspace / CWD: {p.get('cwd')}   (Origine nel Workspace attivo: {'SÌ' if p.get('in_workspace') else 'NO'})\n"
            f"Ultimo Movimento Cartella: {p.get('prev_folder')}  ➔  {p.get('current_folder')}   [File: {p.get('last_target')}]\n"
            f"Diritti & Utente: {p.get('user')} (UID={p.get('uid')}, eUID={p.get('euid')}, Root={'SÌ' if p.get('is_root') else 'NO'})\n"
            f"Linux Capabilities: {caps_txt}\n"
            f"Connessione IP Esterno: {ip_txt}"
        )
        self.proc_detail_label.set_text(detail)

    def _event_matches_filter(self, ev: Dict[str, Any]) -> bool:
        m = self._event_filter_mode
        if m == "moves" and not ev.get("moved"):
            return False
        if m == "outside_ws" and ev.get("target_in_workspace", True):
            return False
        if m == "root" and not ev.get("is_root"):
            return False
        if m == "ext_ip" and not ev.get("remote_ip"):
            return False
        if m == "blocked" and "DENY" not in str(ev.get("decision", "")):
            return False

        q = self._event_search_query.lower().strip()
        if q:
            hay = f"{ev.get('comm')} {ev.get('script')} {ev.get('target_path')} {ev.get('from_folder')} {ev.get('to_folder')} {ev.get('pid')} {ev.get('remote_ip')}".lower()
            if q not in hay:
                return False
        return True

    def _make_event_row(self, ev: Dict[str, Any]) -> Gtk.ListBoxRow:
        row = Gtk.ListBoxRow()
        alert = ev.get("alert_level", "normal")
        if alert in ("critical", "blocked"):
            row.add_css_class("row-critical")
        elif alert == "root":
            row.add_css_class("row-root")
        elif alert == "warning":
            row.add_css_class("row-warning")

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        vbox.set_margin_top(5)
        vbox.set_margin_bottom(5)
        vbox.set_margin_start(10)
        vbox.set_margin_end(10)

        t_str = datetime.datetime.fromtimestamp(ev.get("ts", time.time())).strftime("%H:%M:%S")
        scr = f"[{os.path.basename(ev['script'])}]" if ev.get("script") else ""
        dec = f"  •  🛡️ {ev['decision']}" if ev.get("decision") else ""
        ip_s = f"  •  🌐 {ev['remote_ip']}" if ev.get("remote_ip") else ""
        u_s = "⚡root" if ev.get("is_root") else ev.get("user", "")

        if ev.get("moved"):
            move_str = f"📂 {ev.get('from_folder')}  ➔  📂 {ev.get('to_folder')}"
        else:
            move_str = f"📁 {ev.get('to_folder')}"

        l1 = Gtk.Label(xalign=0.0, ellipsize=Pango.EllipsizeMode.END)
        head = f"[{t_str}]  #{ev.get('chain_depth', 1)}° {ev.get('comm')}{scr} (PID {ev.get('pid')}, {u_s})  —  {ev.get('ops')}{ip_s}{dec}"
        l1.set_markup(f"<b>{GLib.markup_escape_text(head)}</b>")

        l2 = Gtk.Label(xalign=0.0, ellipsize=Pango.EllipsizeMode.MIDDLE)
        l2.add_css_class("dim-label")
        l2.set_text(f"{move_str}   |   File: {ev.get('target_path')}   |   Catena: {ev.get('lineage')}")

        vbox.append(l1)
        vbox.append(l2)
        row.set_child(vbox)
        return row

    def _prepend_event_row(self, ev: Dict[str, Any]) -> None:
        if not self._event_matches_filter(ev):
            return
        row = self._make_event_row(ev)
        self.events_listbox.prepend(row)
        # Keep DOM rows bounded to 140 for snappy GTK performance
        child = self.events_listbox.get_row_at_index(140)
        if child:
            self.events_listbox.remove(child)

    def _refresh_events_list(self) -> None:
        self._clear_listbox(self.events_listbox)
        count = 0
        for ev in reversed(self.events_log):
            if self._event_matches_filter(ev):
                self.events_listbox.append(self._make_event_row(ev))
                count += 1
                if count >= 140:
                    break

    def _refresh_rules_list(self) -> None:
        self._clear_listbox(self.rules_listbox)
        if not self.saved_rules:
            lbl = Gtk.Label(
                label="Nessuna regola personalizzata salvata.\n"
                      "Quando approvi un servizio o comando Root scegliendo 'Sempre', apparirà qui e non verrà più richiesto.",
                xalign=0.0,
                wrap=True,
            )
            lbl.set_margin_top(12)
            lbl.set_margin_start(10)
            self.rules_listbox.append(lbl)
            return

        for r in self.saved_rules:
            rid = r.get("id", "")
            hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            hbox.set_margin_top(6)
            hbox.set_margin_bottom(6)
            hbox.set_margin_start(8)
            hbox.set_margin_end(8)

            sw = Gtk.Switch()
            sw.set_active(bool(r.get("enabled", True)))
            sw.set_valign(Gtk.Align.CENTER)
            sw.connect("notify::active", self._on_rule_switch, rid)
            hbox.append(sw)

            act = r.get("action", "ALLOW")
            icon = "✅ CONSENTI" if act == "ALLOW" else "⛔ BLOCCA"
            dur = "Permanente" if r.get("duration") == "always" else "Sessione"

            vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            vbox.set_hexpand(True)
            t1 = Gtk.Label(xalign=0.0)
            t1.set_markup(
                f"<b>{GLib.markup_escape_text(icon)} — {GLib.markup_escape_text(r.get('name', ''))}</b>  "
                f"<span size='small'>({dur}, utilizzi: {r.get('hits', 0)})</span>"
            )
            t2 = Gtk.Label(xalign=0.0, ellipsize=Pango.EllipsizeMode.END)
            t2.add_css_class("dim-label")
            t2.set_text(f"Criteri: {json.dumps(r.get('criteria', {}), ensure_ascii=False)}")
            vbox.append(t1)
            vbox.append(t2)
            hbox.append(vbox)

            btn_del = Gtk.Button(icon_name="user-trash-symbolic")
            btn_del.add_css_class("destructive-action")
            btn_del.set_valign(Gtk.Align.CENTER)
            btn_del.connect("clicked", self._on_delete_rule_clicked, rid)
            hbox.append(btn_del)

            self.rules_listbox.append(hbox)

    # ------------------------------------------------------------------
    # User Action Handlers
    # ------------------------------------------------------------------
    def _on_activate_root_clicked(self, *_: Any) -> None:
        root_launcher = Path(__file__).resolve().parent.parent.parent / "filesnitch-root-daemon"
        if not root_launcher.exists():
            return
        # Only re-enable config flags if already v2 or user mode; v2 reads config on startup
        if not (self.daemon_status.get("is_root") and int(self.daemon_status.get("protocol_version", 1)) < 2):
            self._send_cmd({
                "cmd": "update_config",
                "config": {
                    "workspace_guard_enabled": self.chk_ws_guard.get_active() or True,
                    "external_ip_guard_enabled": self.chk_ip_guard.get_active() or True,
                    "root_guard_enabled": self.chk_root_guard.get_active() or True,
                },
            })
        subprocess.Popen(
            ["pkexec", str(root_launcher)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def _on_deactivate_root_clicked(self, *_: Any) -> None:
        self._send_cmd({"cmd": "shutdown_daemon"})

    def _on_pause_toggled(self, btn: Gtk.ToggleButton) -> None:
        self._paused_stream = btn.get_active()
        btn.set_label("▶ Riprendi UI" if self._paused_stream else "⏸ Pausa UI")

    def _on_apply_workspace(self, *_: Any) -> None:
        ws = self.ws_entry.get_text().strip()
        if ws:
            ws = os.path.abspath(os.path.expanduser(ws))
            self.ws_entry.set_text(ws)
        self._send_cmd({"cmd": "update_config", "config": {"active_workspace": ws}})

    def _on_pick_workspace_folder(self, *_: Any) -> None:
        if hasattr(Gtk, "FileDialog"):
            dialog = Gtk.FileDialog.new()
            dialog.set_title("Seleziona la Cartella Workspace Protetta")
            cur = self.ws_entry.get_text().strip()
            if cur and os.path.isdir(cur):
                dialog.set_initial_folder(Gio.File.new_for_path(cur))

            def on_picked(dlg: Gtk.FileDialog, res: Gio.AsyncResult) -> None:
                try:
                    gfile = dlg.select_folder_finish(res)
                    if gfile and gfile.get_path():
                        self.ws_entry.set_text(gfile.get_path())
                        self._on_apply_workspace()
                except Exception:
                    pass

            dialog.select_folder(self, None, on_picked)

    def _on_guard_toggled(self, *_: Any) -> None:
        if self._updating_toggles:
            return
        # Never re-arm blocking on legacy v1 root daemon before it's upgraded to v2
        if self.daemon_status.get("is_root") and int(self.daemon_status.get("protocol_version", 1)) < 2:
            return
        self._send_cmd({
            "cmd": "update_config",
            "config": {
                "workspace_guard_enabled": self.chk_ws_guard.get_active(),
                "external_ip_guard_enabled": self.chk_ip_guard.get_active(),
                "root_guard_enabled": self.chk_root_guard.get_active(),
            },
        })

    def _on_proc_search_changed(self, entry: Gtk.SearchEntry) -> None:
        self._proc_search_query = entry.get_text()
        self._refresh_processes_list()

    def _on_ev_search_changed(self, entry: Gtk.SearchEntry) -> None:
        self._event_search_query = entry.get_text()
        self._refresh_events_list()

    def _on_ev_filter_toggled(self, btn: Gtk.ToggleButton, mode: str) -> None:
        if btn.get_active():
            self._event_filter_mode = mode
            self._refresh_events_list()

    def _kill_selected_process(self, sig_name: str) -> None:
        if self._selected_pid > 1:
            self._send_cmd({"cmd": "kill_process", "pid": self._selected_pid, "signal": sig_name})

    def _on_rule_switch(self, sw: Gtk.Switch, _pspec: Any, rule_id: str) -> None:
        self._send_cmd({"cmd": "toggle_rule", "rule_id": rule_id, "enabled": sw.get_active()})

    def _on_delete_rule_clicked(self, _btn: Gtk.Button, rule_id: str) -> None:
        self._send_cmd({"cmd": "delete_rule", "rule_id": rule_id})

    def _on_add_manual_root_rule(self, *_: Any) -> None:
        exe = self.manual_exe_entry.get_text().strip()
        if not exe:
            return
        self.manual_exe_entry.set_text("")
        self._send_cmd({
            "cmd": "add_manual_rule",
            "name": f"Root Fidato: {os.path.basename(exe)}",
            "action": "ALLOW",
            "duration": "always",
            "criteria": {"exe": exe, "is_root": True},
            "description": f"Servizio/binario root autorizzato manualmente: {exe}",
        })

    def _on_save_paths_clicked(self, *_: Any) -> None:
        pbuf = self.paths_textview.get_buffer()
        ptxt = pbuf.get_text(pbuf.get_start_iter(), pbuf.get_end_iter(), False)
        paths = [l.strip() for l in ptxt.splitlines() if l.strip().startswith("/")]

        nbuf = self.noise_textview.get_buffer()
        ntxt = nbuf.get_text(nbuf.get_start_iter(), nbuf.get_end_iter(), False)
        noise = [l.strip() for l in ntxt.splitlines() if l.strip()]

        if paths:
            self._send_cmd({
                "cmd": "update_config",
                "config": {"monitored_paths": paths, "noise_patterns": noise},
            })

    def _on_run_demo_movement(self, *_: Any) -> None:
        """Runs a harmless child script inside active_workspace that walks folders and attempts an outside-workspace read."""
        ws = self.cfg.get("active_workspace") or "/tmp"
        if not os.path.isdir(ws):
            ws = "/tmp"
        demo_code = (
            "import os, time\n"
            f"ws = {ws!r}\n"
            "for sub in ['', 'filesnitch', 'opensnitch']:\n"
            "    d = os.path.join(ws, sub) if sub else ws\n"
            "    if os.path.isdir(d):\n"
            "        os.chdir(d)\n"
            "        entries = os.listdir(d)[:3]\n"
            "        for e in entries:\n"
            "            p = os.path.join(d, e)\n"
            "            if os.path.isfile(p):\n"
            "                try:\n"
            "                    open(p, 'rb').read(64)\n"
            "                except Exception:\n"
            "                    pass\n"
            "        time.sleep(0.35)\n"
            "# Now attempt to touch /tmp outside the workspace to demonstrate Workspace Escape detection!\n"
            "try:\n"
            "    with open('/tmp/filesnitch_outside_workspace_test.txt', 'w') as f:\n"
            "        f.write('test uscita workspace\\n')\n"
            "except PermissionError:\n"
            "    pass\n"
        )
        subprocess.Popen(
            [sys.executable, "-c", demo_code],
            cwd=ws,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _on_close_request(self, *_: Any) -> bool:
        self._closing = True
        if self.daemon_status.get("is_root"):
            self._send_cmd({"cmd": "shutdown_daemon"})
            time.sleep(0.15)
        with self._sock_lock:
            if self._sock:
                try:
                    self._sock.close()
                except OSError:
                    pass
        return False


class FileSnitchApp(Adw.Application):
    def __init__(self) -> None:
        super().__init__(
            application_id="org.filesnitch.Desktop",
            flags=Gio.ApplicationFlags.NON_UNIQUE,
        )

    def do_activate(self) -> None:
        win = self.props.active_window
        if not win:
            win = FileSnitchWindow(self)
        win.present()


def run_desktop_app() -> int:
    app = FileSnitchApp()
    return app.run(sys.argv)
