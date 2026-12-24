"""Deep /proc process, script lineage, privilege, capability, and external IP inspector."""

import ipaddress
import os
import pwd
import socket
import struct
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import INTERPRETER_NAMES, PRIVILEGE_ESCALATION_BINARIES

CAP_NAMES = {
    0: "CAP_CHOWN",
    1: "CAP_DAC_OVERRIDE",
    2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER",
    4: "CAP_FSETID",
    5: "CAP_KILL",
    6: "CAP_SETGID",
    7: "CAP_SETUID",
    8: "CAP_SETPCAP",
    10: "CAP_NET_BIND_SERVICE",
    12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW",
    16: "CAP_SYS_MODULE",
    17: "CAP_SYS_RAWIO",
    18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE",
    21: "CAP_SYS_ADMIN",
    23: "CAP_SYS_NICE",
    24: "CAP_SYS_RESOURCE",
    27: "CAP_MKNOD",
    29: "CAP_AUDIT_WRITE",
    31: "CAP_SETFCAP",
    38: "CAP_PERFMON",
    39: "CAP_BPF",
}

BROWSER_NAMES = {
    "firefox", "firefox-bin", "chrome", "chromium", "google-chrome",
    "brave", "vivaldi-bin", "opera", "epiphany", "WebExtensions", "Isolated Web Co",
}


def decode_capabilities(cap_hex: str) -> List[str]:
    try:
        val = int(cap_hex.strip(), 16)
    except ValueError:
        return []
    if val == 0:
        return []
    # Full root capability mask check
    if val >= 0x1FFFFFFFFFF:
        return ["ALL_ROOT_CAPS"]
    names = []
    for bit, name in CAP_NAMES.items():
        if val & (1 << bit):
            names.append(name)
    return names[:8]


def _parse_ipv4(hex_ip: str) -> str:
    try:
        packed = struct.pack("<I", int(hex_ip, 16))
        return socket.inet_ntop(socket.AF_INET, packed)
    except Exception:
        return ""


def _parse_ipv6(hex_ip: str) -> str:
    try:
        if len(hex_ip) != 32:
            return ""
        words = [int(hex_ip[i:i + 8], 16) for i in range(0, 32, 8)]
        packed = struct.pack("<4I", *words)
        addr = socket.inet_ntop(socket.AF_INET6, packed)
        if addr.startswith("::ffff:"):
            return addr[7:]
        return addr
    except Exception:
        return ""


_LAN_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def classify_ip(ip_str: str) -> str:
    """Return 'loopback', 'lan', or 'internet'."""
    if not ip_str:
        return "none"
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback or ip_obj.is_unspecified:
            return "loopback"
        if any(ip_obj in net for net in _LAN_NETWORKS):
            return "lan"
        return "internet"
    except ValueError:
        return "none"


class NetworkSocketCache:
    """Maps kernel socket inodes from /proc/net/{tcp,tcp6,udp,udp6} to remote IP endpoints."""

    def __init__(self, ttl_sec: float = 0.5) -> None:
        self.ttl_sec = ttl_sec
        self.last_refresh = 0.0
        self.inode_map: Dict[str, Dict[str, Any]] = {}

    def refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and (now - self.last_refresh) < self.ttl_sec:
            return
        self.last_refresh = now
        new_map: Dict[str, Dict[str, Any]] = {}

        sources = [
            ("/proc/net/tcp", "tcp", False),
            ("/proc/net/tcp6", "tcp6", True),
            ("/proc/net/udp", "udp", False),
            ("/proc/net/udp6", "udp6", True),
        ]
        for path, proto, is_v6 in sources:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()[1:]
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                local_hex, rem_hex, state_hex = parts[1], parts[2], parts[3]
                inode = parts[9]
                if inode == "0" or ":" not in rem_hex or ":" not in local_hex:
                    continue
                rem_ip_h, rem_port_h = rem_hex.split(":", 1)
                loc_ip_h, loc_port_h = local_hex.split(":", 1)
                rem_port = int(rem_port_h, 16)
                loc_port = int(loc_port_h, 16)
                if rem_port == 0:
                    continue
                rem_ip = _parse_ipv6(rem_ip_h) if is_v6 else _parse_ipv4(rem_ip_h)
                loc_ip = _parse_ipv6(loc_ip_h) if is_v6 else _parse_ipv4(loc_ip_h)
                scope = classify_ip(rem_ip)
                if scope == "loopback" or scope == "none":
                    continue
                # Detect likely inbound service ports (e.g., 22 SSH, <1024, or server ports)
                inbound_hint = loc_port in (22, 80, 443, 2222, 8000, 8080, 8443, 3000, 5000, 4444, 9000) or loc_port < 1024
                new_map[inode] = {
                    "proto": proto,
                    "local_ip": loc_ip,
                    "local_port": loc_port,
                    "remote_ip": rem_ip,
                    "remote_port": rem_port,
                    "scope": scope,  # 'internet' or 'lan'
                    "state": state_hex,
                    "inbound_hint": inbound_hint,
                }
        self.inode_map = new_map

    def find_pid_remote_sockets(self, pid: int) -> List[Dict[str, Any]]:
        self.refresh()
        fd_dir = f"/proc/{pid}/fd"
        found: List[Dict[str, Any]] = []
        seen_ips: Set[str] = set()
        try:
            entries = os.listdir(fd_dir)
        except OSError:
            entries = []

        need_force_refresh = False
        inodes: List[str] = []
        for entry in entries[:64]:
            try:
                target = os.readlink(f"{fd_dir}/{entry}")
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                ino = target[8:-1]
                inodes.append(ino)
                if ino not in self.inode_map:
                    need_force_refresh = True

        if need_force_refresh and inodes:
            self.refresh(force=True)

        for ino in inodes:
            sock_info = self.inode_map.get(ino)
            if sock_info:
                key = f"{sock_info['remote_ip']}:{sock_info['remote_port']}"
                if key not in seen_ips:
                    seen_ips.add(key)
                    found.append(sock_info)

        # Also check SSH_CONNECTION / SSH_CLIENT environment variable if accessible
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                raw_env = f.read(8192)
            for item in raw_env.split(b"\x00"):
                if item.startswith(b"SSH_CONNECTION="):
                    val = item[15:].decode("utf-8", errors="replace").split()
                    if len(val) >= 4:
                        rem_ip, rem_port, loc_ip, loc_port = val[0], val[1], val[2], val[3]
                        scope = classify_ip(rem_ip)
                        if scope in ("internet", "lan"):
                            key = f"{rem_ip}:{rem_port}"
                            if key not in seen_ips:
                                seen_ips.add(key)
                                found.append({
                                    "proto": "ssh",
                                    "local_ip": loc_ip,
                                    "local_port": int(loc_port) if loc_port.isdigit() else 22,
                                    "remote_ip": rem_ip,
                                    "remote_port": int(rem_port) if rem_port.isdigit() else 0,
                                    "scope": scope,
                                    "state": "01",
                                    "inbound_hint": True,
                                })
        except OSError:
            pass

        return found


class ProcessInspector:
    """Extracts full process lineage, x-th script info, workspace/CWD, privileges, and external IPs."""

    def __init__(self) -> None:
        self.net_cache = NetworkSocketCache(ttl_sec=0.5)
        self._uid_cache: Dict[int, str] = {}

    def uid_to_name(self, uid: int) -> str:
        if uid < 0:
            return "unknown"
        if uid in self._uid_cache:
            return self._uid_cache[uid]
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            name = str(uid)
        self._uid_cache[uid] = name
        return name

    def _read_single_proc(self, pid: int) -> Optional[Dict[str, Any]]:
        proc_dir = f"/proc/{pid}"
        if not os.path.exists(proc_dir):
            return None

        comm = ""
        ppid = 0
        uid = -1
        euid = -1
        suid = -1
        gid = -1
        cap_eff = "0"

        try:
            with open(f"{proc_dir}/status", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("Name:\t"):
                        comm = line[6:].strip()
                    elif line.startswith("PPid:\t"):
                        ppid = int(line[6:].strip() or "0")
                    elif line.startswith("Uid:\t"):
                        parts = line[5:].split()
                        if len(parts) >= 3:
                            uid, euid, suid = int(parts[0]), int(parts[1]), int(parts[2])
                    elif line.startswith("Gid:\t"):
                        parts = line[5:].split()
                        if parts:
                            gid = int(parts[0])
                    elif line.startswith("CapEff:\t"):
                        cap_eff = line[7:].strip()
        except (OSError, ValueError):
            return None

        try:
            exe = os.readlink(f"{proc_dir}/exe")
            if exe.endswith(" (deleted)"):
                exe = exe[:-10]
        except OSError:
            exe = ""

        try:
            cwd = os.readlink(f"{proc_dir}/cwd")
        except OSError:
            cwd = ""

        argv: List[str] = []
        try:
            with open(f"{proc_dir}/cmdline", "rb") as f:
                raw = f.read(4096)
            if raw:
                argv = [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]
        except OSError:
            pass

        tty = ""
        try:
            fd0 = os.readlink(f"{proc_dir}/fd/0")
            if fd0.startswith("/dev/pts/") or fd0.startswith("/dev/tty"):
                tty = fd0.replace("/dev/", "")
        except OSError:
            pass

        script_path, is_script = self._extract_script(exe, comm, argv, cwd)

        return {
            "pid": pid,
            "ppid": ppid,
            "comm": comm or (os.path.basename(exe) if exe else f"pid-{pid}"),
            "exe": exe,
            "cwd": cwd,
            "argv": argv,
            "cmdline": " ".join(argv) if argv else (exe or comm),
            "script": script_path,
            "is_script": is_script,
            "uid": uid,
            "euid": euid,
            "suid": suid,
            "gid": gid,
            "user": self.uid_to_name(euid if euid >= 0 else uid),
            "real_user": self.uid_to_name(uid),
            "is_root": (uid == 0 or euid == 0),
            "caps": decode_capabilities(cap_eff),
            "tty": tty or "bg",
        }

    def _extract_script(self, exe: str, comm: str, argv: List[str], cwd: str) -> Tuple[str, bool]:
        base = os.path.basename(exe) if exe else comm
        if base not in INTERPRETER_NAMES and comm not in INTERPRETER_NAMES:
            # Check if argv[0] itself is a script with shebang (e.g. ./deploy.sh)
            if argv and any(argv[0].endswith(ext) for ext in (".sh", ".py", ".js", ".ts", ".pl", ".rb", ".php")):
                cand = argv[0]
                if not os.path.isabs(cand) and cwd:
                    cand = os.path.normpath(os.path.join(cwd, cand))
                return cand, True
            return "", False

        # Walk argv[1:] to locate script file or inline -c / -e code
        skip_next = False
        for idx, arg in enumerate(argv[1:], start=1):
            if skip_next:
                skip_next = False
                continue
            if arg in ("-c", "-e", "--eval"):
                snippet = argv[idx + 1][:80] if idx + 1 < len(argv) else ""
                return f"inline({base} {arg} {snippet!r})", True
            if arg == "-m" and idx + 1 < len(argv):
                return f"module:{argv[idx + 1]}", True
            if arg.startswith("-"):
                continue
            cand = arg
            if not os.path.isabs(cand) and cwd:
                full = os.path.normpath(os.path.join(cwd, cand))
                if os.path.exists(full) or "/" in cand or "." in cand:
                    cand = full
            return cand, True
        return "", False

    def inspect(self, pid: int, active_workspace: str = "", fallback: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Build complete process & lineage snapshot for dashboard and gatekeeper rules."""
        chain: List[Dict[str, Any]] = []
        visited: Set[int] = set()
        cur = pid
        while cur > 0 and cur not in visited and len(chain) < 12:
            visited.add(cur)
            info = self._read_single_proc(cur)
            if not info:
                break
            chain.append(info)
            if info["ppid"] <= 0 or info["ppid"] == cur:
                break
            cur = info["ppid"]

        if not chain:
            # Process exited very quickly; synthesize from C sensor fallback metadata
            fb = fallback or {}
            uid = int(fb.get("uid", -1))
            euid = int(fb.get("euid", uid))
            comm = fb.get("comm") or os.path.basename(fb.get("exe", "")) or f"pid-{pid}"
            base_info = {
                "pid": pid,
                "ppid": int(fb.get("ppid", 0)),
                "comm": comm,
                "exe": fb.get("exe", ""),
                "cwd": fb.get("cwd", ""),
                "argv": [],
                "cmdline": fb.get("exe") or comm,
                "script": "",
                "is_script": False,
                "uid": uid,
                "euid": euid,
                "suid": euid,
                "gid": -1,
                "user": self.uid_to_name(euid if euid >= 0 else uid),
                "real_user": self.uid_to_name(uid),
                "is_root": (uid == 0 or euid == 0 or bool(fb.get("suid_root"))),
                "caps": ["ALL_ROOT_CAPS"] if (uid == 0 or euid == 0) else [],
                "tty": "bg",
            }
            chain = [base_info]

        proc = dict(chain[0])
        # Reverse chain so index 0 is top ancestor (e.g. systemd -> sshd -> bash -> python3)
        ancestors_top_down = list(reversed(chain))
        chain_depth = len(ancestors_top_down)

        # Build human-readable lineage string ("1° systemd -> 2° sshd -> 3° bash -> 4° python3 deploy.py")
        lineage_labels: List[str] = []
        for idx, node in enumerate(ancestors_top_down, start=1):
            label = node["comm"]
            if node["script"]:
                s_short = os.path.basename(node["script"]) if "/" in node["script"] else node["script"]
                label = f"{label}[{s_short}]"
            lineage_labels.append(f"#{idx} {label}({node['pid']})")

        # Determine if process or any ancestor in its session belongs to active_workspace
        ws_norm = active_workspace.rstrip("/") if active_workspace else ""
        origin_workspace = ""
        in_workspace_lineage = False
        if ws_norm:
            for node in chain:
                ncwd = (node.get("cwd") or "").rstrip("/")
                if ncwd and (ncwd == ws_norm or ncwd.startswith(ws_norm + "/")):
                    in_workspace_lineage = True
                    origin_workspace = node.get("cwd") or ws_norm
                    break

        # Detect remote/external IP across process and its parent chain (excluding pure desktop browser parent unless executing shell/script)
        remote_endpoints: List[Dict[str, Any]] = []
        remote_owner_comm = ""
        for depth_idx, node in enumerate(chain):
            # Stop climbing at PID 1 or display manager / systemd --user
            if node["pid"] <= 1 or node["comm"] in ("systemd", "gdm3", "gdm-session-wor", "gnome-shell"):
                break
            # Skip normal desktop browser outbound sockets if the browser itself is just opening files,
            # UNLESS a child shell/script was spawned!
            if depth_idx == 0 and node["comm"] in BROWSER_NAMES and not proc.get("is_script"):
                continue
            socks = self.net_cache.find_pid_remote_sockets(node["pid"])
            if socks:
                remote_endpoints.extend(socks)
                remote_owner_comm = f"{node['comm']}({node['pid']})"
                break

        primary_remote = None
        for ep in remote_endpoints:
            if ep["scope"] == "internet":
                primary_remote = ep
                break
        if not primary_remote and remote_endpoints:
            primary_remote = remote_endpoints[0]

        # Detect privilege escalation transition (e.g. non-root parent -> root child or SUID binary)
        parent_non_root = any(not n["is_root"] and n["uid"] > 0 for n in chain[1:])
        target_path = (fallback or {}).get("path", "")
        is_escalation_bin = (
            target_path in PRIVILEGE_ESCALATION_BINARIES
            or proc.get("exe") in PRIVILEGE_ESCALATION_BINARIES
            or bool((fallback or {}).get("suid_root"))
        )

        proc.update({
            "chain_depth": chain_depth,
            "lineage": " → ".join(lineage_labels),
            "lineage_nodes": [
                {
                    "step": i + 1,
                    "pid": n["pid"],
                    "comm": n["comm"],
                    "exe": n["exe"],
                    "script": n["script"],
                    "cwd": n["cwd"],
                    "user": n["user"],
                    "is_root": n["is_root"],
                }
                for i, n in enumerate(ancestors_top_down)
            ],
            "in_workspace_lineage": in_workspace_lineage or bool((fallback or {}).get("in_workspace")),
            "origin_workspace": origin_workspace or (ws_norm if (fallback or {}).get("in_workspace") else ""),
            "remote_ip": primary_remote["remote_ip"] if primary_remote else "",
            "remote_port": primary_remote["remote_port"] if primary_remote else 0,
            "remote_proto": primary_remote["proto"] if primary_remote else "",
            "remote_scope": primary_remote["scope"] if primary_remote else "local",
            "remote_inbound": bool(primary_remote["inbound_hint"]) if primary_remote else False,
            "remote_owner": remote_owner_comm,
            "parent_non_root": parent_non_root,
            "is_escalation_bin": is_escalation_bin,
        })
        return proc
