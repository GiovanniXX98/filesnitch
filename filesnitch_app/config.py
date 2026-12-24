"""FileSnitch configuration, default monitored paths, trusted system daemons, and noise filters."""

import json
import os
from pathlib import Path
from typing import Dict, List, Any

SOCKET_PATH = "/dev/shm/filesnitch.sock"

DEFAULT_USER_HOME = os.environ.get("SUDO_USER") and f"/home/{os.environ['SUDO_USER']}" or str(Path.home())
if DEFAULT_USER_HOME == "/root" and os.path.isdir("/home/giovanni"):
    DEFAULT_USER_HOME = "/home/giovanni"

DEFAULT_MONITORED_PATHS: List[str] = [
    DEFAULT_USER_HOME,
    "/etc",
    "/root",
    "/tmp",
    "/usr/local",
]

DEFAULT_NOISE_PATTERNS: List[str] = [
    "/.cache/",
    "/.local/share/gvfs-metadata/",
    "/.local/share/Trash/",
    "/.local/share/nautilus/tags",
    "/.config/google-chrome/",
    "/.config/chromium/",
    "/.config/Antigravity IDE/logs/",
    "/.config/Antigravity IDE/Dictionaries",
    "/.config/Antigravity IDE/Shared Dictionary",
    "/.config/Code/logs/",
    "/snap/whatsapp-desktop-linux/",
    "/.mozilla/firefox/",
    "/__pycache__/",
    ".pyc",
    "/filesnitch.sock",
]

# Classic Linux system daemons & background services allowed to operate as root
# without prompting unless connected to an external non-LAN IP running scripts in /tmp or /home.
CLASSIC_SYSTEM_DAEMONS: List[str] = [
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/usr/sbin/cron",
    "/usr/sbin/anacron",
    "/usr/sbin/logrotate",
    "/usr/sbin/NetworkManager",
    "/usr/sbin/ModemManager",
    "/usr/sbin/wpa_supplicant",
    "/usr/sbin/cupsd",
    "/usr/sbin/rsyslogd",
    "/usr/sbin/irqbalance",
    "/usr/sbin/thermald",
    "/usr/sbin/smartd",
    "/usr/sbin/ufw",
    "/usr/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/libexec/polkitd",
    "/usr/lib/polkit-1/",
    "/usr/libexec/udisks2/",
    "/usr/libexec/upowerd",
    "/usr/libexec/accounts-daemon",
    "/usr/libexec/fwupd/",
    "/usr/libexec/packagekitd",
    "/usr/libexec/power-profiles-daemon",
    "/usr/libexec/rtkit-daemon",
    "/usr/libexec/colord",
    "/usr/libexec/bolt",
    "/usr/libexec/switcheroo-control",
    "/usr/sbin/gdm3",
    "/usr/libexec/gdm-",
    "/usr/lib/snapd/snapd",
    "/usr/bin/dockerd",
    "/usr/bin/containerd",
    "/usr/sbin/avahi-daemon",
    "/usr/sbin/bluetoothd",
]

PRIVILEGE_ESCALATION_BINARIES: List[str] = [
    "/usr/bin/sudo",
    "/usr/bin/pkexec",
    "/usr/bin/su",
    "/bin/su",
    "/usr/bin/doas",
    "/usr/bin/newgrp",
    "/usr/bin/sg",
    "/usr/bin/passwd",
    "/usr/bin/chsh",
]

INTERPRETER_NAMES = {
    "python", "python3", "python3.10", "python3.11", "python3.12", "python3.13", "python3.14",
    "bash", "sh", "dash", "zsh", "fish", "ksh",
    "node", "nodejs", "deno", "bun", "ts-node",
    "perl", "ruby", "php", "lua", "awk", "gawk", "Rscript",
}


def get_config_dir() -> Path:
    """Return shared user config directory even when daemon runs as root via pkexec/sudo."""
    base = Path(DEFAULT_USER_HOME) / ".config" / "filesnitch"
    base.mkdir(parents=True, exist_ok=True)
    (base / "rules").mkdir(parents=True, exist_ok=True)
    # If running as root, ensure user keeps ownership of config dir
    if os.geteuid() == 0 and os.path.exists(DEFAULT_USER_HOME):
        try:
            st = os.stat(DEFAULT_USER_HOME)
            os.chown(base, st.st_uid, st.st_gid)
            os.chown(base / "rules", st.st_uid, st.st_gid)
        except OSError:
            pass
    return base


def get_default_config() -> Dict[str, Any]:
    default_ws = str(Path("/home/giovanni/Scrivania/APP/app9"))
    if not os.path.isdir(default_ws):
        default_ws = DEFAULT_USER_HOME
    return {
        "active_workspace": default_ws,
        "workspace_guard_enabled": True,
        "external_ip_guard_enabled": True,
        "root_guard_enabled": True,
        "treat_lan_as_external": True,
        "default_timeout_action": "ALLOW",
        "prompt_timeout_sec": 15,
        "monitored_paths": list(DEFAULT_MONITORED_PATHS),
        "noise_patterns": list(DEFAULT_NOISE_PATTERNS),
        "trusted_system_daemons": list(CLASSIC_SYSTEM_DAEMONS),
    }


def load_config() -> Dict[str, Any]:
    cfg_file = get_config_dir() / "config.json"
    cfg = get_default_config()
    if cfg_file.exists():
        try:
            with open(cfg_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg.update(loaded)
        except Exception:
            pass
    return cfg


def save_config(cfg: Dict[str, Any]) -> None:
    cfg_dir = get_config_dir()
    cfg_file = cfg_dir / "config.json"
    tmp_file = cfg_dir / "config.json.tmp"
    with open(tmp_file, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    os.replace(tmp_file, cfg_file)
    if os.geteuid() == 0 and os.path.exists(DEFAULT_USER_HOME):
        try:
            st = os.stat(DEFAULT_USER_HOME)
            os.chown(cfg_file, st.st_uid, st.st_gid)
        except OSError:
            pass
