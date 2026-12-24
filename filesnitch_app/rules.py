"""OpenSnitch-inspired persistent & session Rule Engine for FileSnitch Gatekeeper."""

import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import DEFAULT_USER_HOME, PRIVILEGE_ESCALATION_BINARIES, get_config_dir

SYSTEM_EXEC_DIRS = (
    "/usr/bin/",
    "/bin/",
    "/usr/sbin/",
    "/sbin/",
    "/usr/lib/",
    "/lib/",
    "/usr/libexec/",
)

STANDARD_READONLY_PREFIXES = (
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/usr/share/",
    "/usr/include/",
    "/etc/ld.so",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/passwd",
    "/etc/group",
    "/etc/ssl/",
    "/etc/ca-certificates/",
    "/etc/alternatives/",
    "/etc/python",
)


def _norm_dir(p: str) -> str:
    if not p:
        return ""
    stripped = p.rstrip("/")
    return stripped if stripped else "/"


def path_is_inside(path: str, folder: str) -> bool:
    if not path or not folder:
        return False
    f = _norm_dir(folder)
    if f == "/":
        return path.startswith("/")
    return path == f or path.startswith(f + "/")


class RuleEngine:
    """Evaluates workspace escape, external IP script execution, and root privilege rules."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.rules_dir: Path = get_config_dir() / "rules"
        self.persistent_rules: List[Dict[str, Any]] = []
        self.session_rules: List[Dict[str, Any]] = []
        self.load_persistent_rules()

    def load_persistent_rules(self) -> None:
        with self._lock:
            self.rules_dir.mkdir(parents=True, exist_ok=True)
            loaded: List[Dict[str, Any]] = []
            for fp in sorted(self.rules_dir.glob("*.json")):
                try:
                    with open(fp, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict) and data.get("id"):
                        data["_file"] = str(fp)
                        loaded.append(data)
                except Exception:
                    continue
            self.persistent_rules = loaded

    def list_all_rules(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for r in self.persistent_rules:
                c = {k: v for k, v in r.items() if not k.startswith("_")}
                out.append(c)
            for r in self.session_rules:
                c = {k: v for k, v in r.items() if not k.startswith("_")}
                out.append(c)
            return out

    def add_rule(
        self,
        name: str,
        action: str,  # "ALLOW" or "DENY"
        duration: str,  # "once", "session", "always"
        criteria: Dict[str, Any],
        description: str = "",
    ) -> Optional[Dict[str, Any]]:
        action = action.upper()
        if duration == "once":
            return None

        now_iso = datetime.now(timezone.utc).isoformat()
        rule_id = f"rule-{int(time.time())}-{uuid.uuid4().hex[:6]}"
        safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", name.lower()).strip("_")[:40] or "custom"
        rule: Dict[str, Any] = {
            "id": rule_id,
            "name": name,
            "description": description,
            "created": now_iso,
            "enabled": True,
            "action": action,
            "duration": duration,
            "criteria": criteria,
            "hits": 0,
        }

        with self._lock:
            if duration == "always":
                fp = self.rules_dir / f"{safe_slug}_{rule_id[-6:]}.json"
                with open(fp, "w", encoding="utf-8") as f:
                    json.dump(rule, f, indent=2, ensure_ascii=False)
                if os.geteuid() == 0 and os.path.exists(DEFAULT_USER_HOME):
                    try:
                        st = os.stat(DEFAULT_USER_HOME)
                        os.chown(fp, st.st_uid, st.st_gid)
                    except OSError:
                        pass
                rule_mem = dict(rule)
                rule_mem["_file"] = str(fp)
                self.persistent_rules.insert(0, rule_mem)
            else:
                self.session_rules.insert(0, dict(rule))
        return rule

    def delete_rule(self, rule_id: str) -> bool:
        with self._lock:
            for idx, r in enumerate(self.session_rules):
                if r.get("id") == rule_id:
                    self.session_rules.pop(idx)
                    return True
            for idx, r in enumerate(self.persistent_rules):
                if r.get("id") == rule_id:
                    fp = r.get("_file")
                    if fp and os.path.exists(fp):
                        try:
                            os.remove(fp)
                        except OSError:
                            pass
                    self.persistent_rules.pop(idx)
                    return True
        return False

    def toggle_rule(self, rule_id: str, enabled: bool) -> bool:
        with self._lock:
            for collection, persistent in ((self.persistent_rules, True), (self.session_rules, False)):
                for r in collection:
                    if r.get("id") == rule_id:
                        r["enabled"] = bool(enabled)
                        if persistent and r.get("_file"):
                            clean = {k: v for k, v in r.items() if not k.startswith("_")}
                            try:
                                with open(r["_file"], "w", encoding="utf-8") as f:
                                    json.dump(clean, f, indent=2, ensure_ascii=False)
                            except OSError:
                                pass
                        return True
        return False

    def _rule_matches(self, rule: Dict[str, Any], ctx: Dict[str, Any]) -> bool:
        if not rule.get("enabled", True):
            return False
        crit = rule.get("criteria") or {}

        # Match trigger reason if specified
        r_reason = crit.get("reason")
        if r_reason and r_reason != "*" and r_reason != ctx.get("reason"):
            return False

        # Match executable
        r_exe = crit.get("exe")
        if r_exe and r_exe != "*":
            # Support matching either process exe OR target exec binary (e.g. /usr/bin/sudo or service binary)
            if ctx.get("exe") != r_exe and ctx.get("target_path") != r_exe:
                return False

        # Match script path
        r_script = crit.get("script")
        if r_script and r_script != "*":
            if ctx.get("script") != r_script and ctx.get("target_path") != r_script:
                return False

        # Match target path or prefix
        r_target = crit.get("target_prefix")
        if r_target and r_target != "*":
            tpath = ctx.get("target_path", "")
            if tpath != r_target and not path_is_inside(tpath, r_target):
                return False

        # Match remote IP
        r_ip = crit.get("remote_ip")
        if r_ip and r_ip != "*":
            if ctx.get("remote_ip") != r_ip:
                return False

        # Match user / root requirement
        if "is_root" in crit and crit["is_root"] is not None:
            if bool(crit["is_root"]) != bool(ctx.get("is_root_event")):
                return False

        return True

    def match_saved_rule(self, ctx: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            # Precedence: persistent rules then session rules
            for r in self.persistent_rules:
                if self._rule_matches(r, ctx):
                    r["hits"] = int(r.get("hits", 0)) + 1
                    return r
            for r in self.session_rules:
                if self._rule_matches(r, ctx):
                    r["hits"] = int(r.get("hits", 0)) + 1
                    return r
        return None

    def _is_trusted_system_daemon(
        self,
        proc: Dict[str, Any],
        target_path: str,
        trusted_list: List[str],
    ) -> bool:
        """True if this is a classic Linux background system service (not user-spawned escalation or /tmp script)."""
        # Never auto-trust explicit escalation binaries like sudo, pkexec, su!
        if target_path in PRIVILEGE_ESCALATION_BINARIES or proc.get("exe") in PRIVILEGE_ESCALATION_BINARIES:
            return False

        # Never auto-trust executing files inside /home or /tmp
        if target_path.startswith(("/home/", "/tmp/", "/dev/shm/")):
            return False
        if proc.get("script") and proc["script"].startswith(("/home/", "/tmp/", "/dev/shm/")):
            return False

        # If spawned from a non-root user session (e.g. user shell/AI workspace escalating to root), must prompt!
        if proc.get("parent_non_root"):
            return False

        exe = proc.get("exe") or ""
        for entry in trusted_list:
            if not entry:
                continue
            if entry.endswith("/"):
                if exe.startswith(entry) or target_path.startswith(entry):
                    return True
            else:
                if exe == entry or target_path == entry:
                    return True

        # Also trust PID 1 (systemd) directly launching standard /usr/sbin or /usr/lib system helpers
        # when there is no remote IP and no non-root parent in lineage
        lineage_nodes = proc.get("lineage_nodes") or []
        all_system_root = bool(lineage_nodes) and all(n.get("is_root") for n in lineage_nodes)
        if all_system_root and not proc.get("remote_ip"):
            if target_path.startswith(("/usr/lib/", "/lib/", "/usr/libexec/")):
                return True
        return False

    def _detect_out_of_workspace_arg(self, argv: List[str], cwd: str, active_ws: str) -> str:
        """Check if command arguments reference a path outside the active workspace."""
        for arg in argv[1:]:
            if not arg or arg.startswith("-"):
                continue
            cand = ""
            if arg.startswith("/"):
                cand = os.path.normpath(arg)
            elif arg.startswith(("~", "../")):
                expanded = os.path.expanduser(arg)
                if not os.path.isabs(expanded) and cwd:
                    cand = os.path.normpath(os.path.join(cwd, expanded))
                elif os.path.isabs(expanded):
                    cand = os.path.normpath(expanded)
            if cand and not path_is_inside(cand, active_ws):
                if not cand.startswith(STANDARD_READONLY_PREFIXES) and not cand.startswith("/dev/"):
                    return cand
        return ""

    def evaluate_gatekeeper(
        self,
        proc: Dict[str, Any],
        target_path: str,
        ops: str,
        suid_root: bool,
        cfg: Dict[str, Any],
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """
        Evaluate whether an intercepted kernel operation can proceed automatically
        or must freeze the process and ask Giovanni via the GTK4 Gatekeeper dialog.

        Returns:
            ("ALLOW" | "DENY" | "PROMPT", prompt_context_or_None)
        """
        is_exec = "EXEC" in ops
        active_ws = _norm_dir(cfg.get("active_workspace", ""))
        reasons: List[str] = []
        primary_reason = ""
        reason_detail = ""
        effective_target = target_path

        # 1. Check External IP executing a program or script
        remote_ip = proc.get("remote_ip", "")
        remote_scope = proc.get("remote_scope", "local")
        allow_lan_trigger = bool(cfg.get("treat_lan_as_external", True))
        is_external_ip = remote_ip and (
            remote_scope == "internet" or (allow_lan_trigger and remote_scope == "lan")
        )
        if cfg.get("external_ip_guard_enabled", True) and is_external_ip:
            if is_exec or proc.get("is_script") or proc.get("remote_inbound"):
                reasons.append("EXTERNAL_IP")
                primary_reason = "EXTERNAL_IP"
                scope_lbl = "INTERNET PUBBLICO" if remote_scope == "internet" else "RETE ESTERNA/LAN"
                reason_detail = (
                    f"Processo collegato a IP esterno {remote_ip}:{proc.get('remote_port')} "
                    f"({scope_lbl} via {proc.get('remote_owner') or proc.get('comm')}) "
                    f"sta eseguendo {target_path}"
                )

        # 2. Check Root Privileges / Escalation (excluding classic trusted system daemons)
        is_root_event = bool(proc.get("is_root") or suid_root or proc.get("is_escalation_bin"))
        if cfg.get("root_guard_enabled", True) and is_root_event:
            trusted_daemons = cfg.get("trusted_system_daemons") or []
            if not self._is_trusted_system_daemon(proc, target_path, trusted_daemons):
                reasons.append("ROOT_PRIVILEGE")
                if not primary_reason:
                    primary_reason = "ROOT_PRIVILEGE"
                    if target_path in PRIVILEGE_ESCALATION_BINARIES or suid_root:
                        reason_detail = (
                            f"Richiesta di elevazione privilegi ROOT tramite {os.path.basename(target_path)} "
                            f"(da utente {proc.get('real_user')})"
                        )
                    else:
                        reason_detail = (
                            f"Esecuzione con privilegi ROOT (UID={proc.get('uid')}, eUID={proc.get('euid')}) "
                            f"di {target_path}"
                        )

        # 3. Check Workspace Boundary Escape
        if cfg.get("workspace_guard_enabled", True) and active_ws and proc.get("in_workspace_lineage"):
            escaped_path = ""
            if not path_is_inside(target_path, active_ws):
                if is_exec:
                    # Executing standard /usr/bin tool inside workspace is fine UNLESS:
                    # - target binary/script itself lives outside system dirs (e.g. /tmp/payload.sh, /home/giovanni/other/run.sh, /root/...)
                    # - OR its command-line arguments target a path outside the workspace!
                    if not target_path.startswith(SYSTEM_EXEC_DIRS):
                        escaped_path = target_path
                    else:
                        arg_out = self._detect_out_of_workspace_arg(
                            proc.get("argv") or [], proc.get("cwd") or "", active_ws
                        )
                        if arg_out:
                            escaped_path = arg_out
                else:
                    # File open/read/write outside active workspace
                    if not target_path.startswith(STANDARD_READONLY_PREFIXES):
                        escaped_path = target_path

            if escaped_path:
                reasons.append("WORKSPACE_ESCAPE")
                effective_target = escaped_path
                if not primary_reason:
                    primary_reason = "WORKSPACE_ESCAPE"
                    reason_detail = (
                        f"Il processo nel workspace '{active_ws}' sta uscendo dai confini "
                        f"verso '{escaped_path}'"
                    )

        if not reasons:
            return "ALLOW", None

        ctx = {
            "reason": primary_reason,
            "all_reasons": reasons,
            "reason_detail": reason_detail,
            "pid": proc.get("pid"),
            "comm": proc.get("comm"),
            "exe": proc.get("exe") or target_path,
            "script": proc.get("script", ""),
            "cmdline": proc.get("cmdline", ""),
            "cwd": proc.get("cwd", ""),
            "workspace": active_ws,
            "target_path": effective_target,
            "raw_target_path": target_path,
            "ops": ops,
            "uid": proc.get("uid"),
            "euid": proc.get("euid"),
            "user": proc.get("user"),
            "real_user": proc.get("real_user"),
            "is_root_event": is_root_event,
            "caps": proc.get("caps") or [],
            "chain_depth": proc.get("chain_depth", 1),
            "lineage": proc.get("lineage", ""),
            "lineage_nodes": proc.get("lineage_nodes") or [],
            "remote_ip": remote_ip,
            "remote_port": proc.get("remote_port", 0),
            "remote_scope": remote_scope,
            "remote_owner": proc.get("remote_owner", ""),
        }

        matched = self.match_saved_rule(ctx)
        if matched:
            act = matched.get("action", "ALLOW").upper()
            ctx["matched_rule"] = matched.get("name", matched.get("id", "rule"))
            return ("DENY" if act == "DENY" else "ALLOW"), ctx

        return "PROMPT", ctx
