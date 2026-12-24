"""Wayland-safe Inline Gatekeeper Permission Panel (zero modal popup windows, zero Mutter/GNOME Shell stack crashes)."""

import os
import time
from typing import Any, Callable, Dict, List, Tuple

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import GLib, Gtk, Pango


REASON_STYLES: Dict[str, Tuple[str, str]] = {
    "WORKSPACE_ESCAPE": (
        "🚨 USCITA DAL WORKSPACE RILEVATA",
        "#f59e0b",
    ),
    "EXTERNAL_IP": (
        "🌐 ESECUZIONE SCRIPT DA INDIRIZZO IP ESTERNO",
        "#ef4444",
    ),
    "ROOT_PRIVILEGE": (
        "⚡ RICHIESTA PRIVILEGI ROOT (AMMINISTRATORE)",
        "#a855f7",
    ),
}


class GatekeeperPromptDialog(Gtk.Box):
    """
    Inline GTK4 permission panel embedded inside FileSnitchWindow's Gtk.Revealer.
    Avoids creating separate Wayland transient modal windows (preventing GNOME Shell stack crashes).
    """

    def __init__(
        self,
        prompt: Dict[str, Any],
        on_decide: Callable[[int, str, str, str], None],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.prompt = prompt
        self.req_id = int(prompt["req_id"])
        self.on_decide = on_decide
        self._resolved = False

        self.timeout_sec = max(5, int(prompt.get("timeout_sec", 15)))
        self.created_ts = float(prompt.get("created_ts", time.time()))
        self.default_action = str(prompt.get("default_action", "ALLOW")).upper()

        self.set_margin_top(8)
        self.set_margin_bottom(8)
        self.set_margin_start(14)
        self.set_margin_end(14)
        self.add_css_class("kpi-card")

        reason = prompt.get("reason", "ROOT_PRIVILEGE")
        headline, accent_hex = REASON_STYLES.get(
            reason,
            ("🛡️ CONTROLLO ESECUZIONE FILESNITCH", "#3b82f6"),
        )

        # Header row: Title + Countdown Progress
        top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        lbl_head = Gtk.Label(xalign=0.0, hexpand=True)
        lbl_head.set_markup(
            f"<span size='medium' weight='bold' foreground='{accent_hex}'>"
            f"{GLib.markup_escape_text(headline)}</span>  —  "
            f"<span>{GLib.markup_escape_text(prompt.get('reason_detail', ''))}</span>"
        )
        lbl_head.set_ellipsize(Pango.EllipsizeMode.END)
        top_row.append(lbl_head)

        self.progress = Gtk.ProgressBar(show_text=True)
        self.progress.set_size_request(250, -1)
        self.progress.set_valign(Gtk.Align.CENTER)
        top_row.append(self.progress)
        self.append(top_row)

        # Compact details grid (2 columns x 3 rows)
        grid = Gtk.Grid(column_spacing=16, row_spacing=4)
        self.append(grid)

        depth = prompt.get("chain_depth", 1)
        prog_str = f"#{depth}° {prompt.get('exe') or prompt.get('comm')} (PID {prompt.get('pid')})"
        if prompt.get("script"):
            prog_str += f"  •  Script: {prompt['script']}"

        rights_str = f"{prompt.get('real_user')} → {prompt.get('user')} (UID={prompt.get('uid')}, eUID={prompt.get('euid')})"
        if prompt.get("remote_ip"):
            rights_str += f"  •  🌐 IP Esterno: {prompt['remote_ip']}:{prompt.get('remote_port')}"

        items = [
            ("Programma / Script:", prog_str),
            ("Bersaglio & Comando:", f"[{prompt.get('ops', 'EXEC')}] {prompt.get('target_path')}   |   Cmd: {prompt.get('cmdline', '-')[:110]}"),
            ("Catena & Diritti:", f"{prompt.get('lineage', '-')}   |   {rights_str}"),
        ]
        for idx, (k, v) in enumerate(items):
            kl = Gtk.Label(label=k, xalign=0.0)
            kl.add_css_class("dim-label")
            vl = Gtk.Label(label=v, xalign=0.0, hexpand=True, selectable=True)
            vl.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
            grid.attach(kl, 0, idx, 1, 1)
            grid.attach(vl, 1, idx, 1, 1)

        # Action bar: Scope + Duration + [BLOCCA] [CONSENTI]
        act_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.append(act_row)

        self._durations: List[Tuple[str, str]] = [
            ("once", "Ricorda: Una volta"),
            ("always", "Ricorda: Sempre (non chiedere più)"),
            ("session", "Ricorda: Sessione attuale"),
        ]
        self.dur_combo = Gtk.DropDown.new_from_strings([d[1] for d in self._durations])
        self.dur_combo.set_selected(1 if reason == "ROOT_PRIVILEGE" else 0)
        act_row.append(self.dur_combo)

        self._scopes: List[Tuple[str, str]] = [
            ("exact", f"Ambito: Questo comando su {os.path.basename(prompt.get('target_path', '')) or 'bersaglio'}"),
            ("root_service", "Ambito: Servizio/Comando Root (ovunque)"),
            ("folder", "Ambito: Intera cartella bersaglio"),
            ("program_everywhere", "Ambito: Questo programma ovunque"),
        ]
        if prompt.get("remote_ip"):
            self._scopes.append(("remote_ip", f"Ambito: IP Esterno {prompt['remote_ip']}"))

        self.scope_combo = Gtk.DropDown.new_from_strings([s[1] for s in self._scopes])
        self.scope_combo.set_selected(1 if reason == "ROOT_PRIVILEGE" else 0)
        self.scope_combo.set_hexpand(True)
        act_row.append(self.scope_combo)

        btn_deny = Gtk.Button(label="⛔ BLOCCA")
        btn_deny.add_css_class("destructive-action")
        btn_deny.connect("clicked", lambda *_: self._submit("DENY"))
        act_row.append(btn_deny)

        btn_allow = Gtk.Button(label="✅ CONSENTI")
        btn_allow.add_css_class("suggested-action")
        btn_allow.connect("clicked", lambda *_: self._submit("ALLOW"))
        act_row.append(btn_allow)

        self._update_countdown()
        GLib.timeout_add(250, self._update_countdown)

    def _update_countdown(self) -> bool:
        if self._resolved:
            return False
        elapsed = time.time() - self.created_ts
        rem = max(0.0, self.timeout_sec - elapsed)
        frac = max(0.0, min(1.0, rem / float(self.timeout_sec)))
        act_it = "BLOCCA" if self.default_action == "DENY" else "CONSENTI"
        self.progress.set_fraction(frac)
        self.progress.set_text(f"Auto-{act_it} tra {int(rem)}s")
        if rem <= 0.0:
            self._submit(self.default_action)
            return False
        return True

    def mark_externally_resolved(self) -> None:
        self._resolved = True

    def _submit(self, decision: str) -> None:
        if self._resolved:
            return
        self._resolved = True
        dur_idx = self.dur_combo.get_selected()
        scope_idx = self.scope_combo.get_selected()
        duration = self._durations[dur_idx][0] if 0 <= dur_idx < len(self._durations) else "once"
        scope = self._scopes[scope_idx][0] if 0 <= scope_idx < len(self._scopes) else "exact"
        self.on_decide(self.req_id, decision, duration, scope)
