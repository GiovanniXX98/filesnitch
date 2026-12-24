"""Rootless live watcher (/proc CWD & open-FD scanner + inotify) when kernel root daemon isn't active yet."""

import ctypes
import os
import select
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Set, Tuple

IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_CLOSE_WRITE = 0x00000008
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0x00000800
IN_CLOEXEC = 0x00080000

EVENT_HEADER = struct.Struct("iIII")


class UserModeWatcher:
    """Tracks live process folder movements in user space without requiring root."""

    def __init__(
        self,
        on_event: Callable[[Dict], None],
        get_monitored_paths: Callable[[], List[str]],
        get_noise_patterns: Callable[[], List[str]],
    ) -> None:
        self.on_event = on_event
        self.get_monitored_paths = get_monitored_paths
        self.get_noise_patterns = get_noise_patterns
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._self_pid = os.getpid()
        self._last_pid_cwd: Dict[int, str] = {}
        self._last_pid_exe: Dict[int, str] = {}
        self._known_open_fds: Dict[int, Set[str]] = {}

    def start(self) -> None:
        self._stop.clear()
        t_proc = threading.Thread(target=self._proc_poll_loop, name="UserProcScanner", daemon=True)
        t_ino = threading.Thread(target=self._inotify_loop, name="UserInotify", daemon=True)
        self._threads = [t_proc, t_ino]
        for t in self._threads:
            t.start()

    def stop(self) -> None:
        self._stop.set()

    def _is_watched(self, path: str) -> bool:
        if not path:
            return False
        for noise in self.get_noise_patterns():
            if noise and noise in path:
                return False
        for prefix in self.get_monitored_paths():
            p = prefix.rstrip("/") or "/"
            if p == "/" or path == p or path.startswith(p + "/"):
                return True
        return False

    def _proc_poll_loop(self) -> None:
        """Polls /proc every 0.45s to detect process spawns, CWD movements, and active file handles."""
        first_pass = True
        while not self._stop.is_set():
            now = time.time()
            active_pids: Set[int] = set()
            try:
                entries = [int(e) for e in os.listdir("/proc") if e.isdigit()]
            except OSError:
                entries = []

            for pid in entries:
                if pid == self._self_pid or pid <= 2:
                    continue
                active_pids.add(pid)
                try:
                    cwd = os.readlink(f"/proc/{pid}/cwd")
                except OSError:
                    continue

                try:
                    exe = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    exe = ""

                prev_cwd = self._last_pid_cwd.get(pid)
                prev_exe = self._last_pid_exe.get(pid)
                self._last_pid_cwd[pid] = cwd
                if exe:
                    self._last_pid_exe[pid] = exe

                if prev_cwd is None:
                    # Newly discovered process (or initial snapshot for interesting user/workspace processes)
                    if not first_pass and exe and self._is_watched(cwd):
                        self.on_event({
                            "type": "obs",
                            "pid": pid,
                            "ops": "EXEC",
                            "path": exe if self._is_watched(exe) else cwd,
                            "is_dir": not bool(exe and self._is_watched(exe)),
                            "source": "user_proc",
                        })
                    elif first_pass and self._is_watched(cwd):
                        self.on_event({
                            "type": "obs",
                            "pid": pid,
                            "ops": "CWD",
                            "path": cwd,
                            "is_dir": True,
                            "source": "user_proc",
                        })
                elif prev_cwd != cwd and self._is_watched(cwd):
                    self.on_event({
                        "type": "obs",
                        "pid": pid,
                        "ops": "CHDIR",
                        "path": cwd,
                        "is_dir": True,
                        "source": "user_proc",
                    })
                elif exe and prev_exe and exe != prev_exe and self._is_watched(cwd):
                    self.on_event({
                        "type": "obs",
                        "pid": pid,
                        "ops": "EXEC",
                        "path": exe,
                        "is_dir": False,
                        "source": "user_proc",
                    })

                # Track open file descriptors in watched folders: ONLY emit when a NEW file is opened!
                if self._is_watched(cwd):
                    try:
                        fds = os.listdir(f"/proc/{pid}/fd")[:32]
                    except OSError:
                        fds = []
                    current_targets: Set[str] = set()
                    prev_targets = self._known_open_fds.get(pid)
                    for fd_str in fds:
                        if fd_str in ("0", "1", "2"):
                            continue
                        try:
                            target = os.readlink(f"/proc/{pid}/fd/{fd_str}")
                        except OSError:
                            continue
                        if not target.startswith("/") or target.startswith(("/dev/", "/proc/", "/sys/", "/usr/lib/", "/lib/")):
                            continue
                        if self._is_watched(target):
                            current_targets.add(target)
                            if not first_pass and prev_targets is not None and target not in prev_targets:
                                self.on_event({
                                    "type": "obs",
                                    "pid": pid,
                                    "ops": "OPEN",
                                    "path": target,
                                    "is_dir": os.path.isdir(target),
                                    "source": "user_fd",
                                })
                    self._known_open_fds[pid] = current_targets

            # Prune exited PIDs
            stale = [p for p in self._last_pid_cwd if p not in active_pids]
            for p in stale:
                self._last_pid_cwd.pop(p, None)
                self._last_pid_exe.pop(p, None)
                self._known_open_fds.pop(p, None)

            first_pass = False
            self._stop.wait(0.45)

    def _inotify_loop(self) -> None:
        """Uses Linux inotify via libc to report instant file CREATE/WRITE/DELETE/MOVE in watched folders."""
        try:
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            ino_fd = libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        except Exception:
            return
        if ino_fd < 0:
            return

        wd_to_path: Dict[int, str] = {}
        mask = IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE

        def add_watches() -> None:
            max_watches = 600
            for root_base in self.get_monitored_paths():
                if not os.path.isdir(root_base) or len(wd_to_path) >= max_watches:
                    continue
                for dirpath, dirnames, _ in os.walk(root_base):
                    if len(wd_to_path) >= max_watches:
                        break
                    # Prune hidden cache/heavy dirs
                    dirnames[:] = [
                        d for d in dirnames
                        if d not in (".cache", "node_modules", ".git", "__pycache__", "Trash", ".mozilla")
                        and not any(n and n.strip("/") in d for n in self.get_noise_patterns())
                    ][:30]
                    if not self._is_watched(dirpath):
                        continue
                    wd = libc.inotify_add_watch(ino_fd, dirpath.encode("utf-8", errors="surrogateescape"), ctypes.c_uint32(mask))
                    if wd >= 0:
                        wd_to_path[wd] = dirpath

        try:
            add_watches()
            while not self._stop.is_set():
                rlist, _, _ = select.select([ino_fd], [], [], 0.5)
                if not rlist:
                    continue
                try:
                    raw = os.read(ino_fd, 16384)
                except OSError:
                    continue
                offset = 0
                while offset + EVENT_HEADER.size <= len(raw):
                    wd, ev_mask, _, name_len = EVENT_HEADER.unpack_from(raw, offset)
                    offset += EVENT_HEADER.size
                    name_bytes = raw[offset:offset + name_len].rstrip(b"\x00")
                    offset += name_len
                    base_dir = wd_to_path.get(wd)
                    if not base_dir:
                        continue
                    name_str = name_bytes.decode("utf-8", errors="replace")
                    full_path = os.path.join(base_dir, name_str) if name_str else base_dir
                    if not self._is_watched(full_path):
                        continue
                    if ev_mask & IN_CREATE:
                        op = "CREATE"
                        if (ev_mask & IN_ISDIR) and len(wd_to_path) < 700:
                            nwd = libc.inotify_add_watch(
                                ino_fd, full_path.encode("utf-8", errors="surrogateescape"), ctypes.c_uint32(mask)
                            )
                            if nwd >= 0:
                                wd_to_path[nwd] = full_path
                    elif ev_mask & IN_DELETE:
                        op = "DELETE"
                    elif ev_mask & (IN_MOVED_FROM | IN_MOVED_TO):
                        op = "MOVE"
                    elif ev_mask & IN_CLOSE_WRITE:
                        op = "WRITE"
                    else:
                        op = "MODIFY"

                    # Match likely owner PID whose CWD is closest to full_path
                    best_pid = 0
                    best_len = -1
                    for cand_pid, cand_cwd in list(self._last_pid_cwd.items()):
                        if full_path.startswith(cand_cwd.rstrip("/") + "/") or full_path == cand_cwd:
                            if len(cand_cwd) > best_len:
                                best_len = len(cand_cwd)
                                best_pid = cand_pid

                    if best_pid > 0:
                        self.on_event({
                            "type": "obs",
                            "pid": best_pid,
                            "ops": op,
                            "path": full_path,
                            "is_dir": bool(ev_mask & IN_ISDIR),
                            "source": "user_inotify",
                        })
        finally:
            try:
                os.close(ino_fd)
            except OSError:
                pass
