"""Automated verification suite for FileSnitch (Process Inspector, Rule Engine, Daemon IPC, and GTK4 UI imports)."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from filesnitch_app.config import get_default_config
from filesnitch_app.proc_inspector import ProcessInspector, classify_ip, decode_capabilities
from filesnitch_app.rules import RuleEngine


class TestFileSnitchCore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.rules = RuleEngine()
        self.rules.rules_dir = Path(self.tmpdir.name) / "rules"
        self.rules.rules_dir.mkdir(parents=True, exist_ok=True)
        self.rules.persistent_rules.clear()
        self.rules.session_rules.clear()

        self.cfg = get_default_config()
        self.cfg["active_workspace"] = "/home/giovanni/Scrivania/APP/app9"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_sensor_binary_exists_and_executable(self) -> None:
        sensor = ROOT / "bin" / "filesnitch-sensor"
        self.assertTrue(sensor.exists(), "C fanotify sensor binary must exist")
        self.assertTrue(os.access(sensor, os.X_OK), "C fanotify sensor binary must be executable")

    def test_live_process_inspection_and_script_extraction(self) -> None:
        inspector = ProcessInspector()
        # Spawn a child python script to verify x-th lineage and script extraction
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(2)"],
            cwd=str(ROOT),
        )
        try:
            snap = inspector.inspect(proc.pid, active_workspace=str(ROOT.parent))
            self.assertEqual(snap["pid"], proc.pid)
            self.assertTrue(snap["is_script"])
            self.assertIn("inline(", snap["script"])
            self.assertGreaterEqual(snap["chain_depth"], 2)
            self.assertIn(f"({proc.pid})", snap["lineage"])
            self.assertTrue(snap["in_workspace_lineage"])
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    def test_ip_classification_and_capabilities(self) -> None:
        self.assertEqual(classify_ip("127.0.0.1"), "loopback")
        self.assertEqual(classify_ip("::1"), "loopback")
        self.assertEqual(classify_ip("192.168.1.25"), "lan")
        self.assertEqual(classify_ip("198.51.100.42"), "internet")
        caps = decode_capabilities("00000000002000c2")
        self.assertIn("CAP_SYS_ADMIN", caps)
        self.assertIn("CAP_SETUID", caps)

    def test_workspace_escape_gatekeeper(self) -> None:
        fake_ai_proc = {
            "pid": 9001,
            "comm": "python3",
            "exe": "/usr/bin/python3",
            "script": "/home/giovanni/Scrivania/APP/app9/agent.py",
            "is_script": True,
            "argv": ["python3", "agent.py"],
            "cmdline": "python3 agent.py",
            "cwd": "/home/giovanni/Scrivania/APP/app9",
            "uid": 1000,
            "euid": 1000,
            "user": "giovanni",
            "real_user": "giovanni",
            "is_root": False,
            "caps": [],
            "chain_depth": 4,
            "lineage": "#1 systemd(1) → #2 bash(2000) → #3 node(3000) → #4 python3[agent.py](9001)",
            "lineage_nodes": [{"is_root": False}],
            "in_workspace_lineage": True,
            "remote_ip": "",
            "remote_port": 0,
            "remote_scope": "local",
            "remote_inbound": False,
            "parent_non_root": True,
            "is_escalation_bin": False,
        }

        # 1) Accessing file INSIDE workspace -> auto ALLOW
        dec_in, _ = self.rules.evaluate_gatekeeper(
            fake_ai_proc,
            "/home/giovanni/Scrivania/APP/app9/filesnitch/README.md",
            "OPEN",
            False,
            self.cfg,
        )
        self.assertEqual(dec_in, "ALLOW")

        # 2) Accessing sensitive file OUTSIDE workspace -> PROMPT WORKSPACE_ESCAPE
        dec_out, ctx_out = self.rules.evaluate_gatekeeper(
            fake_ai_proc,
            "/home/giovanni/.ssh/id_rsa",
            "OPEN",
            False,
            self.cfg,
        )
        self.assertEqual(dec_out, "PROMPT")
        assert ctx_out is not None
        self.assertEqual(ctx_out["reason"], "WORKSPACE_ESCAPE")

        # 3) Running /usr/bin/cat with an argument OUTSIDE workspace -> PROMPT WORKSPACE_ESCAPE
        cat_proc = dict(fake_ai_proc, exe="/usr/bin/cat", argv=["/usr/bin/cat", "/home/giovanni/Documenti/segreti.txt"])
        dec_arg, ctx_arg = self.rules.evaluate_gatekeeper(
            cat_proc,
            "/usr/bin/cat",
            "EXEC",
            False,
            self.cfg,
        )
        self.assertEqual(dec_arg, "PROMPT")
        assert ctx_arg is not None
        self.assertEqual(ctx_arg["reason"], "WORKSPACE_ESCAPE")
        self.assertEqual(ctx_arg["target_path"], "/home/giovanni/Documenti/segreti.txt")

    def test_external_ip_script_execution_gatekeeper(self) -> None:
        remote_proc = {
            "pid": 9123,
            "comm": "bash",
            "exe": "/usr/bin/bash",
            "script": "/tmp/ext_payload.sh",
            "is_script": True,
            "argv": ["bash", "/tmp/ext_payload.sh"],
            "cmdline": "bash /tmp/ext_payload.sh",
            "cwd": "/tmp",
            "uid": 1000,
            "euid": 1000,
            "user": "giovanni",
            "real_user": "giovanni",
            "is_root": False,
            "caps": [],
            "chain_depth": 3,
            "lineage": "#1 systemd(1) → #2 sshd(1100) → #3 bash[ext_payload.sh](9123)",
            "lineage_nodes": [{"is_root": True}, {"is_root": False}],
            "in_workspace_lineage": False,
            "remote_ip": "203.0.113.99",
            "remote_port": 52144,
            "remote_scope": "internet",
            "remote_inbound": True,
            "remote_owner": "sshd(1100)",
            "parent_non_root": True,
            "is_escalation_bin": False,
        }
        dec, ctx = self.rules.evaluate_gatekeeper(
            remote_proc,
            "/usr/bin/bash",
            "EXEC",
            False,
            self.cfg,
        )
        self.assertEqual(dec, "PROMPT")
        assert ctx is not None
        self.assertEqual(ctx["reason"], "EXTERNAL_IP")
        self.assertEqual(ctx["remote_ip"], "203.0.113.99")

    def test_root_privilege_and_persistent_never_ask_again_rule(self) -> None:
        # Classic system daemon spawned purely by root systemd -> ALLOW without bothering user
        classic_daemon = {
            "pid": 550,
            "comm": "NetworkManager",
            "exe": "/usr/sbin/NetworkManager",
            "script": "",
            "is_script": False,
            "argv": ["/usr/sbin/NetworkManager", "--no-daemon"],
            "cmdline": "/usr/sbin/NetworkManager --no-daemon",
            "cwd": "/",
            "uid": 0,
            "euid": 0,
            "user": "root",
            "real_user": "root",
            "is_root": True,
            "caps": ["ALL_ROOT_CAPS"],
            "chain_depth": 2,
            "lineage": "#1 systemd(1) → #2 NetworkManager(550)",
            "lineage_nodes": [{"is_root": True}, {"is_root": True}],
            "in_workspace_lineage": False,
            "remote_ip": "",
            "remote_port": 0,
            "remote_scope": "local",
            "remote_inbound": False,
            "parent_non_root": False,
            "is_escalation_bin": False,
        }
        dec_sys, _ = self.rules.evaluate_gatekeeper(
            classic_daemon,
            "/usr/sbin/NetworkManager",
            "EXEC",
            False,
            self.cfg,
        )
        self.assertEqual(dec_sys, "ALLOW")

        # Custom non-whitelisted root service or sudo escalation -> PROMPT ROOT_PRIVILEGE
        custom_root_svc = dict(
            classic_daemon,
            pid=7788,
            comm="custom-backupd",
            exe="/usr/local/sbin/custom-backupd",
            cmdline="/usr/local/sbin/custom-backupd",
        )
        dec_root, ctx_root = self.rules.evaluate_gatekeeper(
            custom_root_svc,
            "/usr/local/sbin/custom-backupd",
            "EXEC",
            False,
            self.cfg,
        )
        self.assertEqual(dec_root, "PROMPT")
        assert ctx_root is not None
        self.assertEqual(ctx_root["reason"], "ROOT_PRIVILEGE")

        # User grants persistent permission ("Sempre — non chiedere più")
        self.rules.add_rule(
            name="Root Servizio: custom-backupd",
            action="ALLOW",
            duration="always",
            criteria={"exe": "/usr/local/sbin/custom-backupd", "is_root": True},
        )

        # Reload rules from disk in a brand-new RuleEngine to prove persistence across restarts!
        reloaded = RuleEngine()
        reloaded.rules_dir = self.rules.rules_dir
        reloaded.load_persistent_rules()

        dec_after, ctx_after = reloaded.evaluate_gatekeeper(
            custom_root_svc,
            "/usr/local/sbin/custom-backupd",
            "EXEC",
            False,
            self.cfg,
        )
        self.assertEqual(dec_after, "ALLOW")
        assert ctx_after is not None
        self.assertIn("custom-backupd", ctx_after.get("matched_rule", ""))

    def test_gtk4_ui_modules_import_cleanly(self) -> None:
        import filesnitch_app.ui.graph_canvas as gc
        import filesnitch_app.ui.main_window as mw
        import filesnitch_app.ui.prompt_dialog as pd

        self.assertTrue(hasattr(gc, "FolderMovementCanvas"))
        self.assertTrue(hasattr(pd, "GatekeeperPromptDialog"))
        self.assertTrue(hasattr(mw, "FileSnitchWindow"))

    def test_per_process_focus_folder_discovery(self) -> None:
        from filesnitch_app.daemon import FileSnitchDaemon

        d = FileSnitchDaemon(force_user_mode=True)
        apps = d._scan_running_apps()
        self.assertGreater(len(apps), 0)
        app_names = {a["name"] for a in apps}
        # Test focusing on antigravity-ide (or python3 fallback)
        target_app = "antigravity-ide" if "antigravity-ide" in app_names else apps[0]["name"]
        d.process_focus = {"mode": "comm", "target": target_app, "include_children": True}
        snap = d._build_process_focus_snapshot()
        self.assertEqual(snap["type"], "focus_snapshot")
        self.assertGreater(snap["matched_count"], 0)
        self.assertGreater(len(snap["folder_nodes"]), 0)
        self.assertGreater(len(snap["used_folders"]), 0)


if __name__ == "__main__":
    unittest.main()
