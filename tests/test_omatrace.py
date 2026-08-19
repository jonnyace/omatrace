import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import omatrace


class RedactionTests(unittest.TestCase):
    def test_redacts_identity_network_and_secret_values(self):
        raw = (
            "user jw opened /home/jw/private.txt on workstation-7\n"
            "contact jw@example.com from 192.168.1.24 or aa:bb:cc:dd:ee:ff\n"
            "Authorization: Bearer super-secret-token\n"
            "API_KEY=sk-live-not-for-sharing\n"
            "https://example.com/callback?token=secret&view=full\n"
            "Omarchy 4.2.1 is useful context\n"
        )

        clean = omatrace.redact(raw, home="/home/jw", username="jw", hostname="workstation-7")

        for secret in (
            "/home/jw",
            "workstation-7",
            "jw@example.com",
            "192.168.1.24",
            "aa:bb:cc:dd:ee:ff",
            "super-secret-token",
            "sk-live-not-for-sharing",
            "token=secret",
        ):
            self.assertNotIn(secret, clean)
        self.assertIn("$HOME/private.txt", clean)
        self.assertIn("<email>", clean)
        self.assertIn("<ip>", clean)
        self.assertIn("Authorization: Bearer <redacted>", clean)
        self.assertIn("token=<redacted>", clean)
        self.assertIn("Omarchy 4.2.1", clean)

    def test_self_check_blocks_surviving_private_values_and_tokens(self):
        leaked = (
            "/home/jw/.ssh/id_ed25519 on workstation-7\n"
            + "ghp_" + "a" * 36 + "\n"
            + "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"
        )

        failures = omatrace.verify_redaction(
            leaked,
            home="/home/jw",
            username="jw",
            hostname="workstation-7",
        )

        self.assertEqual({"home", "username", "hostname", "known-token", "private-key"}, set(failures))


class ProbeTests(unittest.TestCase):
    def test_records_success_without_using_a_shell(self):
        result = omatrace.run_command([sys.executable, "-c", "print('shell healthy')"], timeout=1)

        self.assertEqual("ok", result["status"])
        self.assertEqual("shell healthy", result["output"])
        self.assertGreaterEqual(result["durationMs"], 0)

    def test_records_missing_command_and_timeout(self):
        missing = omatrace.run_command(["omatrace-command-that-does-not-exist"], timeout=1)
        slow = omatrace.run_command([sys.executable, "-c", "import time; time.sleep(1)"], timeout=0.01)

        self.assertEqual("unavailable", missing["status"])
        self.assertEqual("timeout", slow["status"])


class ReportTests(unittest.TestCase):
    def test_builds_redacted_markdown_with_changes_and_failures(self):
        before = {
            "capturedAt": "2026-08-19T12:00:00Z",
            "shell": {"status": "ok", "output": "ok"},
            "clients": {"total": 2, "applications": [], "workspaces": {"1": 2}},
            "plugins": [{"id": "omarchy.clock", "enabled": True}],
            "probes": [],
        }
        after = {
            "capturedAt": "2026-08-19T12:01:00Z",
            "shell": {"status": "error", "output": "socket failed in /home/jw"},
            "clients": {"total": 3, "applications": [], "workspaces": {"1": 2, "2": 1}},
            "plugins": [
                {"id": "omarchy.clock", "enabled": True},
                {"id": "example.new", "enabled": True},
            ],
            "probes": [
                {"name": "Omarchy", "status": "ok", "output": "4.2.1"},
                {"name": "Quickshell", "status": "unavailable", "output": "Command not installed"},
            ],
        }

        markdown, summary = omatrace.build_report(
            before,
            after,
            logs="error for jw@example.com at 10.0.0.8 token=secret",
            home="/home/jw",
            username="jw",
            hostname="workstation-7",
        )

        self.assertIn("# OmaTrace report", markdown)
        self.assertIn("Private by default", markdown)
        self.assertIn("Shell health changed: ok → error", markdown)
        self.assertIn("Plugin enabled: `example.new`", markdown)
        self.assertIn("Quickshell: unavailable", markdown)
        self.assertIn("- Omarchy: `4.2.1`", markdown)
        self.assertIn("Redaction self-check: **CLEAN**", markdown)
        self.assertNotIn("jw@example.com", markdown)
        self.assertNotIn("10.0.0.8", markdown)
        self.assertNotIn("token=secret", markdown)
        self.assertEqual("attention", summary["health"])
        self.assertEqual(3, summary["changeCount"])
        self.assertEqual(
            ["Shell health changed: ok → error", "Visible windows changed: 2 → 3", "Plugin enabled: `example.new`"],
            summary["changes"],
        )


class TraceLifecycleTests(unittest.TestCase):
    def test_collect_snapshot_degrades_when_omarchy_tools_are_absent(self):
        snapshot = omatrace.collect_snapshot()

        self.assertRegex(snapshot["capturedAt"], r"^\d{4}-\d{2}-\d{2}T")
        self.assertIn(snapshot["shell"]["status"], {"ok", "error", "timeout", "unavailable"})
        self.assertIsInstance(snapshot["clients"]["total"], int)
        self.assertIsInstance(snapshot["plugins"], list)
        self.assertEqual({"Omarchy", "Hyprland", "Quickshell", "Kernel"}, {probe["name"] for probe in snapshot["probes"]})

    def test_start_and_finish_write_private_state_and_report(self):
        before = {
            "capturedAt": "2026-08-19T12:00:00Z",
            "shell": {"status": "ok", "output": "ok"},
            "clients": {"total": 1, "applications": [], "workspaces": {"1": 1}},
            "plugins": [],
            "probes": [],
        }
        after = {**before, "capturedAt": "2026-08-19T12:01:00Z"}

        with tempfile.TemporaryDirectory() as directory:
            state_dir = Path(directory) / "state"
            report_dir = Path(directory) / "reports"
            started = omatrace.start_trace(state_dir, snapshot=before)
            finished = omatrace.finish_trace(
                state_dir,
                report_dir,
                snapshot=after,
                logs="all clear",
                identity=("/home/jw", "jw", "workstation-7"),
            )

            self.assertEqual("recording", started["status"])
            self.assertEqual("ready", finished["status"])
            report_path = Path(finished["reportPath"])
            self.assertTrue(report_path.exists())
            self.assertEqual(0o600, report_path.stat().st_mode & 0o777)
            self.assertIn("# OmaTrace report", report_path.read_text())
            self.assertFalse((state_dir / "recording.json").exists())


class CliTests(unittest.TestCase):
    def test_cli_start_status_finish_and_cancel(self):
        script = str(Path(__file__).resolve().parents[1] / "omatrace.py")
        with tempfile.TemporaryDirectory() as directory:
            environment = {**os.environ, "XDG_STATE_HOME": directory}

            started = json.loads(
                __import__("subprocess").run(
                    [sys.executable, script, "start"], capture_output=True, text=True, check=True, env=environment
                ).stdout
            )
            status = json.loads(
                __import__("subprocess").run(
                    [sys.executable, script, "status"], capture_output=True, text=True, check=True, env=environment
                ).stdout
            )
            finished = json.loads(
                __import__("subprocess").run(
                    [sys.executable, script, "finish"], capture_output=True, text=True, check=True, env=environment
                ).stdout
            )
            cancelled = json.loads(
                __import__("subprocess").run(
                    [sys.executable, script, "cancel"], capture_output=True, text=True, check=True, env=environment
                ).stdout
            )

            self.assertEqual("recording", started["status"])
            self.assertEqual("recording", status["status"])
            self.assertEqual("ready", finished["status"])
            self.assertTrue(Path(finished["reportPath"]).exists())
            self.assertIn("Shell logs were not included by default", Path(finished["reportPath"]).read_text())
            self.assertEqual("idle", cancelled["status"])


class ClientSummaryTests(unittest.TestCase):
    def test_summarizes_clients_without_window_titles(self):
        clients = [
            {"class": "org.wezfurlong.wezterm", "title": "customer-secrets.txt", "workspace": {"id": 1}},
            {"class": "org.wezfurlong.wezterm", "title": "prod ssh", "workspace": {"id": 1}},
            {"class": "firefox", "title": "Private medical portal", "workspace": {"id": 3}},
        ]

        summary = omatrace.summarize_clients(json.dumps(clients))
        encoded = json.dumps(summary)

        self.assertEqual(3, summary["total"])
        self.assertEqual(
            [{"application": "org.wezfurlong.wezterm", "count": 2}, {"application": "firefox", "count": 1}],
            summary["applications"],
        )
        self.assertEqual({"1": 2, "3": 1}, summary["workspaces"])
        self.assertNotIn("customer-secrets", encoded)
        self.assertNotIn("medical", encoded.lower())


if __name__ == "__main__":
    unittest.main()
