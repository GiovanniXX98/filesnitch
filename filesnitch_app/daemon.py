"""FileSnitch Daemon: coordinates C kernel fanotify sensor (or user watcher), rules, folder graph, and GTK4 UI clients."""

import collections
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from .config import SOCKET_PATH, load_config, save_config
from .proc_inspector import ProcessInspector
from .rules import RuleEngine, path_is_inside
from .user_watcher import UserModeWatcher


class FileSnitchDaemon:
    """Central daemon serving real-time process-folder movements and Gatekeeper prompts over UNIX socket."""

    def __init__(self, force_user_mode: bool = False) -> None:
        self.cfg = load_config()
        self.inspector = ProcessInspector()
        self.rules = RuleEngine()
        self.is_root_daemon = (os.geteuid() == 0) and not force_user_mode
        self.kernel_perm_enabled = False
        self.mode_name = "user_live"

        self._stop = threading.Event()
        self._clients_lock = threading.Lock()
        self._clients: Dict[socket.socket, Dict[str, Any]] = {}
        self._ui_pid: int = 0

        self._sensor_proc: Optional[subprocess.Popen] = None
        self._sensor_lock = threading.Lock()
        self._user_watcher: Optional[UserModeWatcher] = None

        # State tracking for dashboard
        self._state_lock = threading.RLock()
        self._event_seq = 0
        self.recent_events: Deque[Dict[str, Any]] = collections.deque(maxlen=600)
        # pid -> last folder visited (to draw Folder A -> Folder B movement trails!)
        self.pid_last_folder: Dict[int, str] = {}
        # pid -> rich active process summary
        self.active_processes: Dict[int, Dict[str, Any]] = {}
        # folder_path -> folder node stats
        self.folder_nodes: Dict[str, Dict[str, Any]] = {}
        # (src_folder, dst_folder) -> transition stats
        self.folder_edges: Dict[Tuple[str, str], Dict[str, Any]] = {}
        # req_id -> pending permission request dict
        self.pending_prompts: Dict[int, Dict[str, Any]] = {}

        # Optional live process focus filter selected by the user in the UI
        # mode: "none" | "comm" | "pid"
        self.process_focus: Dict[str, Any] = {
            "mode": "none",
            "target": "",
            "include_children": True,
        }

        self.stats = {
            "total_events": 0,
            "folder_moves": 0,
            "prompts_shown": 0,
            "blocked_count": 0,
            "allowed_rules_hits": 0,
        }

    def _project_bin_sensor(self) -> Path:
        return Path(__file__).resolve().parent.parent / "bin" / "filesnitch-sensor"

    def start(self) -> None:
        signal.signal(signal.SIGTERM, lambda *_: self.shutdown())
        signal.signal(signal.SIGINT, lambda *_: self.shutdown())

        self._start_unix_server()
        if self.is_root_daemon:
            started = self._start_kernel_sensor()
            if not started:
                self._start_user_watcher()
        else:
            self._start_user_watcher()

        # Housekeeping thread for pruning dead PIDs from active_processes
        threading.Thread(target=self._cleanup_loop, name="DaemonCleanup", daemon=True).start()

        while not self._stop.is_set():
            self._stop.wait(0.5)

    def shutdown(self) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        if self._user_watcher:
            self._user_watcher.stop()
        self._send_sensor_cmd("QUIT")
        if self._sensor_proc:
            try:
                self._sensor_proc.terminate()
            except Exception:
                pass
        try:
            if os.path.exists(SOCKET_PATH):
                os.unlink(SOCKET_PATH)
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Sensor management (Root fanotify C sensor vs User mode watcher)
    # ------------------------------------------------------------------
    def _start_kernel_sensor(self) -> bool:
        sensor_bin = self._project_bin_sensor()
        if not sensor_bin.exists():
            return False
        try:
            self._sensor_proc = subprocess.Popen(
                [str(sensor_bin), "/", "/tmp"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
        except Exception:
            self._sensor_proc = None
            return False

        self.mode_name = "fanotify_kernel"
        self._sync_sensor_settings()
        threading.Thread(target=self._sensor_reader_loop, name="FanotifyReader", daemon=True).start()
        return True

    def _sync_sensor_settings(self) -> None:
        if not self._sensor_proc:
            return
        self._send_sensor_cmd(f"SET_PIDS {os.getpid()} {self._ui_pid}")
        ws = self.cfg.get("active_workspace", "") if self.cfg.get("workspace_guard_enabled", True) else ""
        self._send_sensor_cmd(f"SET_WORKSPACE {ws}")
        paths = ":".join(self.cfg.get("monitored_paths") or ["/home", "/etc", "/root", "/tmp", "/usr/local"])
        self._send_sensor_cmd(f"SET_PATHS {paths}")
        if self._ui_pid <= 0:
            gk = 0
        else:
            gk = 1 if (
                self.cfg.get("workspace_guard_enabled", True)
                or self.cfg.get("external_ip_guard_enabled", True)
                or self.cfg.get("root_guard_enabled", True)
            ) else 0
        self._send_sensor_cmd(f"SET_GATEKEEPER {gk}")
        tdef = self.cfg.get("default_timeout_action", "DENY")
        self._send_sensor_cmd(f"SET_TIMEOUT_DEFAULT {tdef}")

    def _send_sensor_cmd(self, cmd: str) -> None:
        with self._sensor_lock:
            if self._sensor_proc and self._sensor_proc.stdin and self._sensor_proc.poll() is None:
                try:
                    self._sensor_proc.stdin.write(cmd + "\n")
                    self._sensor_proc.stdin.flush()
                except Exception:
                    pass

    def _sensor_reader_loop(self) -> None:
        assert self._sensor_proc and self._sensor_proc.stdout
        for raw_line in self._sensor_proc.stdout:
            if self._stop.is_set():
                break
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue

            mtype = msg.get("type")
            if mtype == "status":
                self.kernel_perm_enabled = bool(msg.get("perm_enabled", False))
                self.mode_name = "fanotify_gatekeeper" if self.kernel_perm_enabled else "fanotify_obs"
                self._broadcast({"type": "daemon_status", "status": self._build_status()})
            elif mtype == "obs":
                self._handle_observation_event(msg)
            elif mtype == "perm_req":
                # Process in worker thread or inline fast? Inline for rule cache (<0.5ms),
                # and async pending map when waiting for user UI click so reader never blocks!
                self._handle_permission_request(msg)
            elif mtype == "perm_timeout":
                req_id = int(msg.get("req_id", 0))
                decision = msg.get("decision", "DENY")
                with self._state_lock:
                    prompt = self.pending_prompts.pop(req_id, None)
                    if decision == "DENY":
                        self.stats["blocked_count"] += 1
                if prompt:
                    self._broadcast({
                        "type": "prompt_resolved",
                        "req_id": req_id,
                        "decision": decision,
                        "reason": "timeout",
                    })

    def _start_user_watcher(self) -> None:
        self.mode_name = "user_live"
        self.kernel_perm_enabled = False
        self._user_watcher = UserModeWatcher(
            on_event=self._handle_observation_event,
            get_monitored_paths=lambda: self.cfg.get("monitored_paths", []),
            get_noise_patterns=lambda: self.cfg.get("noise_patterns", []),
        )
        self._user_watcher.start()

    # ------------------------------------------------------------------
    # Event & Gatekeeper processing
    # ------------------------------------------------------------------
    def _folder_for_path(self, target_path: str, is_dir: bool) -> str:
        if not target_path:
            return "/"
        if is_dir:
            return target_path.rstrip("/") or "/"
        parent = os.path.dirname(target_path)
        return parent or "/"

    def _record_movement_and_event(
        self,
        proc: Dict[str, Any],
        target_path: str,
        ops: str,
        is_dir: bool,
        alert_level: str = "normal",
        gatekeeper_decision: str = "",
        reason_badge: str = "",
    ) -> Dict[str, Any]:
        now = time.time()
        pid = int(proc["pid"])
        active_ws = self.cfg.get("active_workspace", "")
        dst_folder = self._folder_for_path(target_path, is_dir)
        in_ws_target = path_is_inside(dst_folder, active_ws) if active_ws else True

        if alert_level == "normal":
            if proc.get("remote_ip") and (proc.get("remote_scope") == "internet" or "EXEC" in ops):
                alert_level = "critical"
                reason_badge = reason_badge or f"IP {proc['remote_ip']}"
            elif proc.get("is_root"):
                alert_level = "root"
                reason_badge = reason_badge or "ROOT"
            elif active_ws and proc.get("in_workspace_lineage") and not in_ws_target:
                alert_level = "warning"
                reason_badge = reason_badge or "FUORI WORKSPACE"

        with self._state_lock:
            self._event_seq += 1
            self.stats["total_events"] += 1

            prev_folder = self.pid_last_folder.get(pid)
            if not prev_folder and proc.get("cwd"):
                prev_folder = proc["cwd"].rstrip("/") or "/"

            moved = False
            if prev_folder and prev_folder != dst_folder:
                moved = True
                self.stats["folder_moves"] += 1
                edge_key = (prev_folder, dst_folder)
                edge = self.folder_edges.get(edge_key)
                if not edge:
                    edge = {
                        "src": prev_folder,
                        "dst": dst_folder,
                        "count": 0,
                        "last_ts": now,
                        "last_comm": proc["comm"],
                        "last_pid": pid,
                        "alert_level": alert_level,
                    }
                    self.folder_edges[edge_key] = edge
                edge["count"] += 1
                edge["last_ts"] = now
                edge["last_comm"] = proc["comm"]
                edge["last_pid"] = pid
                if alert_level in ("critical", "root", "warning") or edge["alert_level"] == "normal":
                    edge["alert_level"] = alert_level
                # Keep graph clean
                if len(self.folder_edges) > 160:
                    oldest_k = min(self.folder_edges, key=lambda k: self.folder_edges[k]["last_ts"])
                    self.folder_edges.pop(oldest_k, None)

            self.pid_last_folder[pid] = dst_folder

            # Update folder nodes
            for fpath in ([prev_folder, dst_folder] if (prev_folder and prev_folder != dst_folder) else [dst_folder]):
                if not fpath:
                    continue
                fnode = self.folder_nodes.get(fpath)
                f_in_ws = path_is_inside(fpath, active_ws) if active_ws else False
                if not fnode:
                    fnode = {
                        "folder": fpath,
                        "in_workspace": f_in_ws,
                        "hits": 0,
                        "last_ts": now,
                        "active_procs": {},
                        "alert_level": "normal",
                    }
                    self.folder_nodes[fpath] = fnode
                fnode["in_workspace"] = f_in_ws
                fnode["hits"] += 1
                fnode["last_ts"] = now
                fnode["active_procs"][str(pid)] = {
                    "pid": pid,
                    "comm": proc["comm"],
                    "script": os.path.basename(proc["script"]) if proc.get("script") else "",
                    "is_root": proc["is_root"],
                    "remote_ip": proc.get("remote_ip", ""),
                    "ops": ops,
                    "ts": now,
                }
                if len(fnode["active_procs"]) > 10:
                    oldest_p = min(fnode["active_procs"], key=lambda k: fnode["active_procs"][k]["ts"])
                    fnode["active_procs"].pop(oldest_p, None)
                if fpath == dst_folder and alert_level in ("critical", "root", "warning"):
                    fnode["alert_level"] = alert_level

            if len(self.folder_nodes) > 80:
                oldest_f = min(self.folder_nodes, key=lambda k: self.folder_nodes[k]["last_ts"])
                self.folder_nodes.pop(oldest_f, None)

            # Update active_processes table
            proc_summary = {
                "pid": pid,
                "ppid": proc["ppid"],
                "comm": proc["comm"],
                "exe": proc["exe"],
                "script": proc["script"],
                "cmdline": proc["cmdline"],
                "cwd": proc["cwd"],
                "current_folder": dst_folder,
                "prev_folder": prev_folder or dst_folder,
                "last_target": target_path,
                "last_ops": ops,
                "user": proc["user"],
                "uid": proc["uid"],
                "euid": proc["euid"],
                "is_root": proc["is_root"],
                "caps": proc["caps"],
                "tty": proc["tty"],
                "chain_depth": proc["chain_depth"],
                "lineage": proc["lineage"],
                "in_workspace": proc["in_workspace_lineage"],
                "target_in_workspace": in_ws_target,
                "remote_ip": proc["remote_ip"],
                "remote_port": proc["remote_port"],
                "remote_scope": proc["remote_scope"],
                "alert_level": alert_level,
                "last_ts": now,
            }
            self.active_processes[pid] = proc_summary

            ev = {
                "id": self._event_seq,
                "ts": now,
                "pid": pid,
                "comm": proc["comm"],
                "exe": proc["exe"],
                "script": proc["script"],
                "cmdline": proc["cmdline"],
                "cwd": proc["cwd"],
                "from_folder": prev_folder or dst_folder,
                "to_folder": dst_folder,
                "moved": moved,
                "target_path": target_path,
                "ops": ops,
                "user": proc["user"],
                "uid": proc["uid"],
                "euid": proc["euid"],
                "is_root": proc["is_root"],
                "caps": proc["caps"],
                "chain_depth": proc["chain_depth"],
                "lineage": proc["lineage"],
                "lineage_nodes": proc["lineage_nodes"],
                "in_workspace": proc["in_workspace_lineage"],
                "target_in_workspace": in_ws_target,
                "remote_ip": proc["remote_ip"],
                "remote_port": proc["remote_port"],
                "remote_scope": proc["remote_scope"],
                "alert_level": alert_level,
                "decision": gatekeeper_decision,
                "reason_badge": reason_badge,
            }
            self.recent_events.append(ev)
        return ev

    def _handle_observation_event(self, msg: Dict[str, Any]) -> None:
        pid = int(msg.get("pid", 0))
        if pid <= 0 or pid == os.getpid() or pid == self._ui_pid:
            return
        target_path = msg.get("path", "")
        if not target_path:
            return

        ops = msg.get("ops", "OPEN")
        is_dir = bool(msg.get("is_dir", False))
        proc = self.inspector.inspect(pid, active_workspace=self.cfg.get("active_workspace", ""), fallback=msg)
        if proc["comm"] in ("filesnitch-sens", "filesnitch"):
            return

        matches_focus = self._proc_matches_focus(proc)

        # Apply global noise filter ONLY when not matching an explicitly focused process!
        is_noisy = False
        for noise in self.cfg.get("noise_patterns") or []:
            if noise and noise in target_path:
                is_noisy = True
                break

        if is_noisy and not matches_focus:
            return

        if not is_noisy:
            ev = self._record_movement_and_event(proc, target_path, ops, is_dir)
            self._broadcast({"type": "event", "event": ev})
        else:
            # Build lightweight event for the focused process view without polluting global history
            active_ws = self.cfg.get("active_workspace", "")
            dst_folder = self._folder_for_path(target_path, is_dir)
            prev_folder = self.pid_last_folder.get(pid) or (proc.get("cwd") or dst_folder)
            self.pid_last_folder[pid] = dst_folder
            ev = {
                "id": 0,
                "ts": time.time(),
                "pid": pid,
                "comm": proc["comm"],
                "exe": proc["exe"],
                "script": proc["script"],
                "cmdline": proc["cmdline"],
                "cwd": proc["cwd"],
                "from_folder": prev_folder,
                "to_folder": dst_folder,
                "moved": prev_folder != dst_folder,
                "target_path": target_path,
                "ops": ops,
                "user": proc["user"],
                "uid": proc["uid"],
                "euid": proc["euid"],
                "is_root": proc["is_root"],
                "caps": proc["caps"],
                "chain_depth": proc["chain_depth"],
                "lineage": proc["lineage"],
                "in_workspace": proc["in_workspace_lineage"],
                "target_in_workspace": path_is_inside(dst_folder, active_ws) if active_ws else True,
                "remote_ip": proc["remote_ip"],
                "remote_port": proc["remote_port"],
                "remote_scope": proc["remote_scope"],
                "alert_level": "root" if proc["is_root"] else "normal",
                "decision": "",
                "reason_badge": "",
            }

        if matches_focus:
            self._broadcast({"type": "focus_event", "event": ev})

    def _handle_permission_request(self, msg: Dict[str, Any]) -> None:
        req_id = int(msg.get("req_id", 0))
        pid = int(msg.get("pid", 0))
        target_path = msg.get("path", "")
        ops = msg.get("ops", "EXEC")
        suid_root = bool(msg.get("suid_root", False))

        if pid == os.getpid() or pid == self._ui_pid or self._ui_pid <= 0:
            self._send_sensor_cmd(f"DECIDE {req_id} ALLOW")
            return

        proc = self.inspector.inspect(pid, active_workspace=self.cfg.get("active_workspace", ""), fallback=msg)
        decision, ctx = self.rules.evaluate_gatekeeper(proc, target_path, ops, suid_root, self.cfg)

        if decision in ("ALLOW", "DENY"):
            self._send_sensor_cmd(f"DECIDE {req_id} {decision}")
            with self._state_lock:
                if ctx and ctx.get("matched_rule"):
                    self.stats["allowed_rules_hits"] += 1
                if decision == "DENY":
                    self.stats["blocked_count"] += 1
            if ctx:
                ev = self._record_movement_and_event(
                    proc,
                    target_path,
                    ops,
                    False,
                    alert_level="blocked" if decision == "DENY" else "normal",
                    gatekeeper_decision=f"{decision} ({ctx.get('matched_rule', 'auto')})",
                    reason_badge=ctx.get("reason", ""),
                )
                self._broadcast({"type": "event", "event": ev})
            return

        # Must prompt the user in GTK4 UI!
        assert ctx is not None
        prompt_payload = {
            "req_id": req_id,
            "created_ts": time.time(),
            "timeout_sec": int(self.cfg.get("prompt_timeout_sec", 25)),
            "default_action": self.cfg.get("default_timeout_action", "DENY"),
            **ctx,
        }
        with self._state_lock:
            self.stats["prompts_shown"] += 1
            self.pending_prompts[req_id] = {
                "prompt": prompt_payload,
                "proc": proc,
                "target_path": target_path,
                "ops": ops,
            }

        self._broadcast({"type": "perm_prompt", "prompt": prompt_payload})

    def resolve_user_prompt(self, msg: Dict[str, Any]) -> None:
        req_id = int(msg.get("req_id", 0))
        decision = str(msg.get("decision", "DENY")).upper()
        if decision not in ("ALLOW", "DENY"):
            decision = "DENY"
        duration = str(msg.get("duration", "once"))  # once | session | always
        scope = str(msg.get("scope", "exact"))  # exact | program_everywhere | root_service | remote_ip | folder

        with self._state_lock:
            entry = self.pending_prompts.pop(req_id, None)
            if decision == "DENY":
                self.stats["blocked_count"] += 1

        # Immediately release kernel fanotify wait!
        self._send_sensor_cmd(f"DECIDE {req_id} {decision}")

        created_rule = None
        if entry:
            p = entry["prompt"]
            proc = entry["proc"]
            if duration in ("session", "always"):
                criteria, rname, rdesc = self._build_rule_from_choice(p, scope)
                created_rule = self.rules.add_rule(
                    name=rname,
                    action=decision,
                    duration=duration,
                    criteria=criteria,
                    description=rdesc,
                )

            ev = self._record_movement_and_event(
                proc,
                entry["target_path"],
                entry["ops"],
                False,
                alert_level="blocked" if decision == "DENY" else ("root" if p.get("is_root_event") else "warning"),
                gatekeeper_decision=f"{decision} ({duration})",
                reason_badge=p.get("reason", ""),
            )
            self._broadcast({"type": "event", "event": ev})

        self._broadcast({
            "type": "prompt_resolved",
            "req_id": req_id,
            "decision": decision,
            "rule_added": created_rule,
        })
        if created_rule:
            self._broadcast({"type": "rules_updated", "rules": self.rules.list_all_rules()})

    def _build_rule_from_choice(self, p: Dict[str, Any], scope: str) -> Tuple[Dict[str, Any], str, str]:
        exe = p.get("exe") or p.get("raw_target_path") or "*"
        script = p.get("script") or ""
        target = p.get("target_path") or "*"
        reason = p.get("reason") or "*"
        base_prog = os.path.basename(script if script else exe) or "proc"

        if scope == "root_service":
            # When approving a root binary/service, don't ask again for this binary running as root!
            target_bin = p.get("raw_target_path") if "EXEC" in p.get("ops", "") else exe
            crit = {
                "exe": target_bin or exe,
                "is_root": True,
            }
            if script:
                crit["script"] = script
            name = f"Root Servizio: {os.path.basename(target_bin or exe)}"
            desc = f"Regola permanente root per {target_bin or exe}"
        elif scope == "program_everywhere":
            crit = {"exe": exe}
            if script:
                crit["script"] = script
            name = f"Programma ovunque: {base_prog}"
            desc = f" Qualsiasi cartella per {script or exe}"
        elif scope == "folder":
            folder = os.path.dirname(target) if not os.path.isdir(target) else target
            crit = {"exe": exe, "target_prefix": folder}
            if script:
                crit["script"] = script
            name = f"{base_prog} in {os.path.basename(folder) or folder}"
            desc = f"Accesso consentito/bloccato alla cartella {folder}"
        elif scope == "remote_ip" and p.get("remote_ip"):
            crit = {"remote_ip": p["remote_ip"], "reason": "EXTERNAL_IP"}
            name = f"IP Esterno {p['remote_ip']}"
            desc = f"Connessioni/esecuzioni associate a {p['remote_ip']}"
        else:
            # exact: program/script + exact target_path + reason
            crit = {
                "exe": exe,
                "target_prefix": target,
                "reason": reason,
            }
            if script:
                crit["script"] = script
            name = f"{base_prog} → {os.path.basename(target) or target}"
            desc = f"{reason}: {script or exe} su {target}"

        return crit, name, desc

    # ------------------------------------------------------------------
    # UNIX Domain Socket Server & Client Protocol
    # ------------------------------------------------------------------
    def _start_unix_server(self) -> None:
        if os.path.exists(SOCKET_PATH):
            # Test if another daemon is alive; if we are root upgrading from user daemon, ask old user daemon to yield!
            try:
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                probe.settimeout(0.6)
                probe.connect(SOCKET_PATH)
                if self.is_root_daemon:
                    probe.sendall(b'{"cmd":"yield_for_root"}\n')
                    time.sleep(0.35)
                probe.close()
            except OSError:
                pass
            try:
                os.unlink(SOCKET_PATH)
            except OSError:
                pass

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(SOCKET_PATH)
        try:
            os.chmod(SOCKET_PATH, 0o666)
        except OSError:
            pass
        srv.listen(8)

        def accept_loop() -> None:
            while not self._stop.is_set():
                try:
                    srv.settimeout(1.0)
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with self._clients_lock:
                    self._clients[conn] = {"lock": threading.Lock(), "pid": 0}
                threading.Thread(target=self._client_loop, args=(conn,), daemon=True).start()
            try:
                srv.close()
            except OSError:
                pass

        threading.Thread(target=accept_loop, name="UnixSocketAccept", daemon=True).start()

    def _build_status(self) -> Dict[str, Any]:
        return {
            "protocol_version": 2,
            "daemon_pid": os.getpid(),
            "is_root": self.is_root_daemon,
            "kernel_perm_enabled": self.kernel_perm_enabled,
            "mode": self.mode_name,
            "config": self.cfg,
            "stats": dict(self.stats),
        }

    def _build_full_snapshot(self) -> Dict[str, Any]:
        with self._state_lock:
            nodes = []
            for fn in self.folder_nodes.values():
                nodes.append({
                    "folder": fn["folder"],
                    "in_workspace": fn["in_workspace"],
                    "hits": fn["hits"],
                    "last_ts": fn["last_ts"],
                    "alert_level": fn["alert_level"],
                    "active_procs": list(fn["active_procs"].values()),
                })
            edges = list(self.folder_edges.values())
            procs = sorted(
                self.active_processes.values(),
                key=lambda x: x["last_ts"],
                reverse=True,
            )[:150]
            events = list(self.recent_events)[-250:]
            prompts = [v["prompt"] for v in self.pending_prompts.values()]

        return {
            "type": "snapshot",
            "status": self._build_status(),
            "folder_nodes": nodes,
            "folder_edges": edges,
            "active_processes": procs,
            "recent_events": events,
            "rules": self.rules.list_all_rules(),
            "pending_prompts": prompts,
        }

    def _send_to_client(self, conn: socket.socket, payload: Dict[str, Any]) -> bool:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._clients_lock:
            meta = self._clients.get(conn)
        if not meta:
            return False
        try:
            with meta["lock"]:
                conn.sendall(raw)
            return True
        except OSError:
            self._drop_client(conn)
            return False

    def _broadcast(self, payload: Dict[str, Any]) -> None:
        with self._clients_lock:
            conns = list(self._clients.keys())
        for c in conns:
            self._send_to_client(c, payload)

    def _drop_client(self, conn: socket.socket) -> None:
        with self._clients_lock:
            meta = self._clients.pop(conn, None)
            remaining_pids = [m["pid"] for m in self._clients.values() if m.get("pid")]
        if meta and meta.get("pid") == self._ui_pid:
            self._ui_pid = remaining_pids[0] if remaining_pids else 0
            if self._ui_pid == 0:
                # Immediately release any frozen kernel processes if UI closes/disconnects!
                with self._state_lock:
                    stale_ids = list(self.pending_prompts.keys())
                    self.pending_prompts.clear()
                for rid in stale_ids:
                    self._send_sensor_cmd(f"DECIDE {rid} ALLOW")
            self._sync_sensor_settings()
        try:
            conn.close()
        except OSError:
            pass

    def _client_loop(self, conn: socket.socket) -> None:
        self._send_to_client(conn, self._build_full_snapshot())
        buf = b""
        while not self._stop.is_set():
            try:
                chunk = conn.recv(16384)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line.strip():
                    continue
                try:
                    req = json.loads(line.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                self._handle_client_command(conn, req)
        self._drop_client(conn)

    def _handle_client_command(self, conn: socket.socket, req: Dict[str, Any]) -> None:
        cmd = req.get("cmd")
        if cmd == "register_ui":
            upid = int(req.get("ui_pid", 0))
            with self._clients_lock:
                if conn in self._clients:
                    self._clients[conn]["pid"] = upid
            if upid > 0:
                self._ui_pid = upid
                self._sync_sensor_settings()
            self._send_to_client(conn, {"type": "daemon_status", "status": self._build_status()})

        elif cmd == "get_snapshot":
            self._send_to_client(conn, self._build_full_snapshot())

        elif cmd == "decide_prompt":
            self.resolve_user_prompt(req)

        elif cmd == "update_config":
            updates = req.get("config") or {}
            if isinstance(updates, dict):
                self.cfg.update(updates)
                save_config(self.cfg)
                self._sync_sensor_settings()
                # Re-tag workspace membership on existing folder nodes
                active_ws = self.cfg.get("active_workspace", "")
                with self._state_lock:
                    for fn in self.folder_nodes.values():
                        fn["in_workspace"] = path_is_inside(fn["folder"], active_ws) if active_ws else False
                self._broadcast({"type": "daemon_status", "status": self._build_status()})

        elif cmd == "delete_rule":
            rid = str(req.get("rule_id", ""))
            if self.rules.delete_rule(rid):
                self._broadcast({"type": "rules_updated", "rules": self.rules.list_all_rules()})

        elif cmd == "toggle_rule":
            rid = str(req.get("rule_id", ""))
            en = bool(req.get("enabled", True))
            if self.rules.toggle_rule(rid, en):
                self._broadcast({"type": "rules_updated", "rules": self.rules.list_all_rules()})

        elif cmd == "add_manual_rule":
            r = self.rules.add_rule(
                name=str(req.get("name", "Regola Manuale")),
                action=str(req.get("action", "ALLOW")),
                duration=str(req.get("duration", "always")),
                criteria=req.get("criteria") or {},
                description=str(req.get("description", "")),
            )
            if r:
                self._broadcast({"type": "rules_updated", "rules": self.rules.list_all_rules()})

        elif cmd == "clear_graph":
            with self._state_lock:
                self.folder_nodes.clear()
                self.folder_edges.clear()
                self.recent_events.clear()
            self._broadcast(self._build_full_snapshot())

        elif cmd == "list_apps":
            self._send_to_client(conn, {
                "type": "apps_list",
                "apps": self._scan_running_apps(),
                "focus": dict(self.process_focus),
            })

        elif cmd == "set_process_focus":
            mode = str(req.get("mode", "none"))
            target = str(req.get("target", "")).strip()
            inc_children = bool(req.get("include_children", True))
            if mode not in ("none", "comm", "pid") or not target:
                self.process_focus = {"mode": "none", "target": "", "include_children": True}
                self._broadcast(self._build_full_snapshot())
            else:
                self.process_focus = {
                    "mode": mode,
                    "target": target,
                    "include_children": inc_children,
                }
                focus_snap = self._build_process_focus_snapshot()
                self._broadcast(focus_snap)

        elif cmd == "kill_process":
            target_pid = int(req.get("pid", 0))
            sig_name = str(req.get("signal", "SIGTERM"))
            sig = signal.SIGKILL if sig_name == "SIGKILL" else signal.SIGTERM
            ok = False
            err = ""
            if target_pid > 1 and target_pid not in (os.getpid(), self._ui_pid):
                try:
                    os.kill(target_pid, sig)
                    ok = True
                except OSError as e:
                    err = str(e)
            self._send_to_client(conn, {
                "type": "kill_result",
                "pid": target_pid,
                "ok": ok,
                "error": err,
            })

        elif cmd == "yield_for_root":
            if not self.is_root_daemon:
                self._broadcast({"type": "daemon_upgrading"})
                self.shutdown()

        elif cmd == "shutdown_daemon":
            with self._state_lock:
                stale_ids = list(self.pending_prompts.keys())
                self.pending_prompts.clear()
            for rid in stale_ids:
                self._send_sensor_cmd(f"DECIDE {rid} ALLOW")
            self._send_sensor_cmd("SET_GATEKEEPER 0")
            self.shutdown()

    def _proc_matches_focus(self, proc: Dict[str, Any]) -> bool:
        f = self.process_focus
        mode = f.get("mode", "none")
        target = str(f.get("target", ""))
        if mode == "none" or not target:
            return False
        inc = bool(f.get("include_children", True))
        nodes = proc.get("lineage_nodes") or []
        if mode == "pid":
            try:
                tpid = int(target)
            except ValueError:
                return False
            if int(proc.get("pid", 0)) == tpid:
                return True
            if inc:
                return any(int(n.get("pid", 0)) == tpid for n in nodes)
            return False
        if mode == "comm":
            tlow = target.lower()
            if (proc.get("comm") or "").lower() == tlow or os.path.basename(proc.get("exe") or "").lower() == tlow:
                return True
            if inc:
                for n in nodes:
                    ncomm = (n.get("comm") or "").lower()
                    nexe = os.path.basename(n.get("exe") or "").lower()
                    if ncomm == tlow or nexe == tlow:
                        return True
            return False
        return False

    def _collect_all_procs_tree(self) -> Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]]:
        """Fast scan of /proc returning pid -> basic info and ppid -> child pids (excluding FileSnitch itself)."""
        exempt = {os.getpid(), self._ui_pid}
        if self._sensor_proc and self._sensor_proc.pid:
            exempt.add(self._sensor_proc.pid)

        procs: Dict[int, Dict[str, Any]] = {}
        children: Dict[int, List[int]] = collections.defaultdict(list)
        try:
            pids = [int(e) for e in os.listdir("/proc") if e.isdigit()]
        except OSError:
            pids = []

        for pid in pids:
            if pid <= 2 or pid in exempt:
                continue
            info = self.inspector._read_single_proc(pid)
            if not info:
                continue
            if info["comm"] in ("filesnitch", "filesnitch-sens"):
                continue
            if "filesnitch_app" in info.get("cmdline", "") or info["cmdline"].endswith("/filesnitch"):
                continue
            procs[pid] = info
            children[info["ppid"]].append(pid)
        return procs, children

    def _scan_running_apps(self) -> List[Dict[str, Any]]:
        """Return grouped running applications/programs so the user can pick any app (e.g. antigravity-ide, agy, python3)."""
        procs, _ = self._collect_all_procs_tree()
        active_ws = self.cfg.get("active_workspace", "")
        groups: Dict[str, Dict[str, Any]] = {}

        for pid, info in procs.items():
            name = os.path.basename(info["exe"]) if info["exe"] else info["comm"]
            if not name:
                name = info["comm"]
            # Skip kernel worker threads (no exe and no cmdline)
            if not info["exe"] and not info["argv"]:
                continue

            g = groups.get(name)
            in_ws = path_is_inside(info.get("cwd", ""), active_ws) if active_ws else False
            if not g:
                g = {
                    "name": name,
                    "comm": info["comm"],
                    "pids": [],
                    "count": 0,
                    "in_workspace": False,
                    "is_root": False,
                    "user": info["user"],
                    "sample_script": "",
                    "sample_cwd": info.get("cwd", ""),
                }
                groups[name] = g
            g["pids"].append(pid)
            g["count"] += 1
            if in_ws:
                g["in_workspace"] = True
                g["sample_cwd"] = info.get("cwd", "")
            if info["is_root"]:
                g["is_root"] = True
            if info["script"] and not g["sample_script"]:
                g["sample_script"] = os.path.basename(info["script"])

        # Sort: workspace apps & non-root user apps first, then by process count
        def sort_key(item: Dict[str, Any]) -> Tuple[int, int, int, str]:
            is_user = 0 if not item["is_root"] else 1
            in_ws_rank = 0 if item["in_workspace"] else 1
            return (in_ws_rank, is_user, -item["count"], item["name"].lower())

        return sorted(groups.values(), key=sort_key)[:120]

    def _build_process_focus_snapshot(self) -> Dict[str, Any]:
        """Scan all folders & files currently used (open FDs, CWD, EXE, and recorded moves) by the selected process."""
        f = self.process_focus
        mode = f.get("mode", "none")
        target = str(f.get("target", ""))
        inc_children = bool(f.get("include_children", True))
        active_ws = self.cfg.get("active_workspace", "")
        now = time.time()

        procs, children_map = self._collect_all_procs_tree()
        seed_pids: Set[int] = set()

        if mode == "pid":
            try:
                tpid = int(target)
                if tpid in procs:
                    seed_pids.add(tpid)
            except ValueError:
                pass
        elif mode == "comm":
            tlow = target.lower()
            for pid, info in procs.items():
                ename = os.path.basename(info["exe"]).lower() if info["exe"] else ""
                if info["comm"].lower() == tlow or ename == tlow:
                    seed_pids.add(pid)

        matched_pids: Set[int] = set(seed_pids)
        if inc_children and seed_pids:
            queue = collections.deque(seed_pids)
            while queue:
                cur = queue.popleft()
                for ch in children_map.get(cur, []):
                    if ch not in matched_pids and ch in procs:
                        matched_pids.add(ch)
                        queue.append(ch)

        focused_nodes: Dict[str, Dict[str, Any]] = {}
        focused_edges: Dict[Tuple[str, str], Dict[str, Any]] = {}
        folder_files: Dict[str, Set[str]] = collections.defaultdict(set)

        def add_folder_touch(
            fpath: str,
            pinfo: Dict[str, Any],
            op_label: str,
            file_path: str = "",
        ) -> None:
            if not fpath or fpath.startswith(("/proc", "/sys", "/dev")):
                return
            fpath = fpath.rstrip("/") or "/"
            in_ws = path_is_inside(fpath, active_ws) if active_ws else False
            node = focused_nodes.get(fpath)
            if not node:
                node = {
                    "folder": fpath,
                    "in_workspace": in_ws,
                    "hits": 0,
                    "last_ts": now,
                    "alert_level": "root" if pinfo.get("is_root") else ("normal" if in_ws else "warning"),
                    "active_procs": {},
                }
                focused_nodes[fpath] = node
            node["hits"] += 1
            node["active_procs"][str(pinfo["pid"])] = {
                "pid": pinfo["pid"],
                "comm": pinfo["comm"],
                "script": os.path.basename(pinfo["script"]) if pinfo.get("script") else "",
                "is_root": pinfo["is_root"],
                "remote_ip": "",
                "ops": op_label,
                "ts": now,
            }
            if file_path:
                folder_files[fpath].add(file_path)

        # 1) Live /proc inspection of CWD, Script, and all Open File Descriptors for every matched PID
        for pid in sorted(matched_pids):
            pinfo = procs[pid]
            cwd = pinfo.get("cwd") or ""
            if cwd:
                add_folder_touch(cwd, pinfo, "CWD")
            if pinfo.get("script") and pinfo["script"].startswith("/"):
                sdir = os.path.dirname(pinfo["script"]) or "/"
                add_folder_touch(sdir, pinfo, "SCRIPT", pinfo["script"])
                if cwd and cwd != sdir:
                    focused_edges[(cwd, sdir)] = {
                        "src": cwd,
                        "dst": sdir,
                        "count": 1,
                        "last_ts": now,
                        "last_comm": pinfo["comm"],
                        "last_pid": pid,
                        "alert_level": "normal" if path_is_inside(sdir, active_ws) else "warning",
                    }

            # Read open files in /proc/<pid>/fd
            try:
                fd_entries = os.listdir(f"/proc/{pid}/fd")[:128]
            except OSError:
                fd_entries = []
            for fd_s in fd_entries:
                try:
                    tpath = os.readlink(f"/proc/{pid}/fd/{fd_s}")
                except OSError:
                    continue
                if not tpath.startswith("/") or tpath.startswith(("/dev/", "/proc/", "/sys/")):
                    continue
                if tpath.endswith(" (deleted)"):
                    tpath = tpath[:-10]
                # Skip shared .so libraries to keep the folder list focused on real data/config/workspace dirs
                if tpath.startswith(("/usr/lib/", "/lib/")) and ".so" in tpath:
                    continue
                is_d = os.path.isdir(tpath)
                fdir = (tpath.rstrip("/") or "/") if is_d else (os.path.dirname(tpath) or "/")
                add_folder_touch(fdir, pinfo, "OPEN_FD", "" if is_d else tpath)
                if cwd and fdir != cwd and not fdir.startswith(("/proc", "/sys", "/dev")):
                    ekey = (cwd, fdir)
                    edge = focused_edges.get(ekey)
                    if not edge:
                        focused_edges[ekey] = {
                            "src": cwd,
                            "dst": fdir,
                            "count": 1,
                            "last_ts": now,
                            "last_comm": pinfo["comm"],
                            "last_pid": pid,
                            "alert_level": "root" if pinfo["is_root"] else ("normal" if path_is_inside(fdir, active_ws) else "warning"),
                        }
                    else:
                        edge["count"] += 1

        # 2) Also overlay any recorded movement events from recent_events for these PIDs
        with self._state_lock:
            hist_events = [ev for ev in self.recent_events if int(ev.get("pid", 0)) in matched_pids]

        for ev in hist_events:
            pid = int(ev["pid"])
            pinfo = procs.get(pid) or {
                "pid": pid,
                "comm": ev.get("comm", "proc"),
                "script": ev.get("script", ""),
                "is_root": ev.get("is_root", False),
            }
            dst = ev.get("to_folder", "")
            src = ev.get("from_folder", "")
            add_folder_touch(dst, pinfo, ev.get("ops", "ACCESS"), ev.get("target_path", ""))
            if src and dst and src != dst:
                add_folder_touch(src, pinfo, "FROM")
                ekey = (src, dst)
                edge = focused_edges.get(ekey)
                if not edge:
                    focused_edges[ekey] = {
                        "src": src,
                        "dst": dst,
                        "count": 1,
                        "last_ts": ev.get("ts", now),
                        "last_comm": pinfo["comm"],
                        "last_pid": pid,
                        "alert_level": ev.get("alert_level", "normal"),
                    }
                else:
                    edge["count"] += 1
                    edge["last_ts"] = max(edge["last_ts"], ev.get("ts", now))

        # Format output for UI
        nodes_out = []
        used_folders_detail = []
        for fpath, fn in sorted(focused_nodes.items(), key=lambda kv: (-kv[1]["hits"], kv[0])):
            procs_list = list(fn["active_procs"].values())
            files_list = sorted(folder_files.get(fpath, set()))[:25]
            nodes_out.append({
                "folder": fpath,
                "in_workspace": fn["in_workspace"],
                "hits": fn["hits"],
                "last_ts": fn["last_ts"],
                "alert_level": fn["alert_level"],
                "active_procs": procs_list[:6],
                "files": files_list,
            })
            used_folders_detail.append({
                "folder": fpath,
                "in_workspace": fn["in_workspace"],
                "hits": fn["hits"],
                "files": files_list,
                "procs": [f"{p['comm']}({p['pid']})" for p in procs_list[:8]],
            })

        matched_proc_summaries = [
            {
                "pid": pid,
                "ppid": procs[pid]["ppid"],
                "comm": procs[pid]["comm"],
                "exe": procs[pid]["exe"],
                "script": procs[pid]["script"],
                "cwd": procs[pid]["cwd"],
                "user": procs[pid]["user"],
                "is_root": procs[pid]["is_root"],
            }
            for pid in sorted(matched_pids)
            if pid in procs
        ]

        return {
            "type": "focus_snapshot",
            "focus": dict(self.process_focus),
            "matched_count": len(matched_pids),
            "matched_processes": matched_proc_summaries,
            "folder_nodes": nodes_out,
            "folder_edges": list(focused_edges.values()),
            "used_folders": used_folders_detail,
        }

    def _cleanup_loop(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(4.0)
            with self._state_lock:
                dead = [pid for pid in self.active_processes if not os.path.exists(f"/proc/{pid}")]
                for pid in dead:
                    self.active_processes.pop(pid, None)
                    self.pid_last_folder.pop(pid, None)
                    for fn in self.folder_nodes.values():
                        fn["active_procs"].pop(str(pid), None)


def main() -> None:
    force_user = "--user-mode" in sys.argv
    daemon = FileSnitchDaemon(force_user_mode=force_user)
    daemon.start()


if __name__ == "__main__":
    main()
