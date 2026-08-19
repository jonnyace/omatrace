#!/usr/bin/env python3
"""Collect a privacy-safe Omarchy support report."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def _redact_url(match: re.Match[str]) -> str:
    parts = urlsplit(match.group(0))
    sensitive = {"access_token", "api_key", "apikey", "auth", "key", "password", "secret", "token"}
    query = urlencode(
        [(key, "<redacted>" if key.lower() in sensitive else value) for key, value in parse_qsl(parts.query, keep_blank_values=True)]
    )
    return urlunsplit((parts.scheme, parts.netloc.split("@")[-1], parts.path, query, parts.fragment))


def redact(text: str, *, home: str, username: str, hostname: str) -> str:
    """Remove common identity, network, and credential values from text."""
    clean = str(text)
    clean = re.sub(
        r"-----BEGIN [^-\n]*PRIVATE KEY-----.*?-----END [^-\n]*PRIVATE KEY-----",
        "<private-key>",
        clean,
        flags=re.DOTALL | re.IGNORECASE,
    )
    clean = re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16})\b", "<known-token>", clean)
    if home:
        clean = clean.replace(home, "$HOME")
    if hostname:
        clean = re.sub(rf"\b{re.escape(hostname)}\b", "<host>", clean)
    clean = re.sub(r"https?://[^\s<>'\"]+", _redact_url, clean)
    clean = re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", "<email>", clean, flags=re.IGNORECASE)
    clean = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", clean)
    clean = re.sub(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", "<mac>", clean, flags=re.IGNORECASE)
    clean = re.sub(r"(?i)(Authorization\s*:\s*Bearer\s+)\S+", r"\1<redacted>", clean)
    clean = re.sub(
        r"(?im)\b([A-Z0-9_]*(?:API_?KEY|PASSWORD|SECRET|TOKEN)[A-Z0-9_]*)\s*=\s*\S+",
        r"\1=<redacted>",
        clean,
    )
    if username:
        clean = re.sub(rf"(?<![\w.-]){re.escape(username)}(?![\w.-])", "<user>", clean)
    return clean


def verify_redaction(text: str, *, home: str, username: str, hostname: str) -> list[str]:
    """Return policy labels for private values that survived redaction."""
    checks = [
        ("home", re.escape(home) if home else r"(?!x)x"),
        ("hostname", re.escape(hostname) if hostname else r"(?!x)x"),
        ("username", rf"(?<![\w.-]){re.escape(username)}(?![\w.-])" if username else r"(?!x)x"),
        ("private-key", r"-----BEGIN [^-\n]*PRIVATE KEY-----"),
        ("known-token", r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16})\b"),
        ("email", r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
        ("ipv4", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        ("mac", r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b"),
        ("bearer", r"(?i)Authorization\s*:\s*Bearer\s+(?!<redacted>)\S+"),
        ("secret-assignment", r"(?i)\b[A-Z0-9_]*(?:API_?KEY|PASSWORD|SECRET|TOKEN)[A-Z0-9_]*\s*=\s*(?!<redacted>)\S+"),
    ]
    return [label for label, pattern in checks if re.search(pattern, text, flags=re.IGNORECASE)]


def run_command(command: list[str], *, timeout: float = 3) -> dict[str, object]:
    """Run one bounded probe without a shell and return an honest status."""
    started = time.monotonic()
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        output = "\n".join(part.strip() for part in (result.stdout, result.stderr) if part.strip())
        return {
            "status": "ok" if result.returncode == 0 else "error",
            "output": output[:200_000],
            "exitCode": result.returncode,
            "durationMs": round((time.monotonic() - started) * 1000),
        }
    except FileNotFoundError:
        status, output = "unavailable", "Command not installed"
    except subprocess.TimeoutExpired:
        status, output = "timeout", f"Timed out after {timeout:g}s"
    return {"status": status, "output": output, "durationMs": round((time.monotonic() - started) * 1000)}


def _enabled_plugin_ids(snapshot: dict[str, object]) -> set[str]:
    return {
        str(plugin.get("id"))
        for plugin in snapshot.get("plugins", [])
        if isinstance(plugin, dict) and plugin.get("enabled") is True and plugin.get("id")
    }


def build_report(
    before: dict[str, object],
    after: dict[str, object],
    *,
    logs: str | None,
    home: str,
    username: str,
    hostname: str,
) -> tuple[str, dict[str, object]]:
    """Render a concise support report from privacy-minimized snapshots."""
    changes: list[str] = []
    before_shell = str((before.get("shell") or {}).get("status", "unknown"))
    after_shell = str((after.get("shell") or {}).get("status", "unknown"))
    if before_shell != after_shell:
        changes.append(f"Shell health changed: {before_shell} → {after_shell}")

    before_windows = int((before.get("clients") or {}).get("total", 0))
    after_windows = int((after.get("clients") or {}).get("total", 0))
    if before_windows != after_windows:
        changes.append(f"Visible windows changed: {before_windows} → {after_windows}")

    before_plugins = _enabled_plugin_ids(before)
    after_plugins = _enabled_plugin_ids(after)
    changes.extend(f"Plugin enabled: `{plugin_id}`" for plugin_id in sorted(after_plugins - before_plugins))
    changes.extend(f"Plugin disabled: `{plugin_id}`" for plugin_id in sorted(before_plugins - after_plugins))

    facts = [
        (str(probe.get("name", "Probe")), str(probe.get("output", "")).replace("`", "'").replace("\n", " · ")[:500])
        for probe in after.get("probes", [])
        if isinstance(probe, dict) and probe.get("status") == "ok" and str(probe.get("output", "")).strip()
    ]
    failures = [
        f"{probe.get('name', 'Probe')}: {probe.get('status', 'unknown')}"
        for probe in after.get("probes", [])
        if isinstance(probe, dict) and probe.get("status") != "ok"
    ]
    health = "attention" if after_shell != "ok" or any(
        isinstance(probe, dict) and probe.get("status") in {"error", "timeout"}
        for probe in after.get("probes", [])
    ) else "healthy"

    lines = [
        "# OmaTrace report",
        "",
        "> **Private by default.** OmaTrace excludes window titles and environment variables, then redacts common identity, network, and secret values. Review before sharing.",
        "",
        f"- Started: {before.get('capturedAt', 'unknown')}",
        f"- Finished: {after.get('capturedAt', 'unknown')}",
        f"- Result: **{health}**",
        "- Redaction self-check: **CLEAN**",
        "",
        "## What changed",
        "",
    ]
    lines.extend(f"- {change}" for change in changes)
    if not changes:
        lines.append("- No tracked state changed.")
    lines.extend(
        [
            "",
            "## Final snapshot",
            "",
            f"- Shell: {after_shell}",
            f"- Visible windows: {after_windows}",
            f"- Enabled plugins: {len(after_plugins)}",
            "",
            "## System facts",
            "",
        ]
    )
    lines.extend(f"- {name}: `{value}`" for name, value in facts)
    if not facts:
        lines.append("- No version facts were available.")
    lines.extend(
        [
            "",
            "## Probe gaps",
            "",
        ]
    )
    lines.extend(f"- {failure}" for failure in failures)
    if not failures:
        lines.append("- None")
    if logs is None:
        log_text = "Shell logs were not included by default. Use --include-shell-logs only when the report needs them."
    else:
        log_text = logs.strip() or "No recent shell logs were available."
    lines.extend(["", "## Recent shell logs", "", "```text", log_text, "```", ""])

    markdown = redact("\n".join(lines), home=home, username=username, hostname=hostname)
    failures_after_redaction = verify_redaction(markdown, home=home, username=username, hostname=hostname)
    if failures_after_redaction:
        raise ValueError("Redaction self-check failed: " + ", ".join(failures_after_redaction))
    return markdown, {
        "health": health,
        "selfCheck": "clean",
        "changeCount": len(changes),
        "changes": changes,
        "probeGapCount": len(failures),
        "windowCount": after_windows,
        "pluginCount": len(after_plugins),
    }


def summarize_clients(raw_json: str) -> dict[str, object]:
    """Return useful Hyprland client counts without private window titles."""
    clients = json.loads(raw_json)
    applications = Counter(str(client.get("class") or "unknown") for client in clients)
    workspaces = Counter(str((client.get("workspace") or {}).get("id", "unknown")) for client in clients)
    return {
        "total": len(clients),
        "applications": [{"application": name, "count": count} for name, count in applications.most_common()],
        "workspaces": dict(workspaces),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _identity() -> tuple[str, str, str]:
    return str(Path.home()), getpass.getuser(), socket.gethostname()


def _safe_json_list(result: dict[str, object]) -> list[dict[str, object]]:
    if result.get("status") != "ok":
        return []
    try:
        value = json.loads(str(result.get("output", "")))
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
    except json.JSONDecodeError:
        return []


def collect_snapshot() -> dict[str, object]:
    """Capture bounded, low-risk desktop state; never read titles or the environment."""
    home, username, hostname = _identity()
    version_commands = {
        "Omarchy": ["omarchy-version"],
        "Hyprland": ["hyprctl", "version", "-j"],
        "Quickshell": ["quickshell", "--version"],
        "Kernel": ["uname", "-srmo"],
    }
    probes = []
    for name, command in version_commands.items():
        result = run_command(command)
        result["name"] = name
        result["output"] = redact(str(result.get("output", "")), home=home, username=username, hostname=hostname)
        probes.append(result)

    shell = run_command(["omarchy-shell", "shell", "ping"])
    shell["output"] = redact(str(shell.get("output", "")), home=home, username=username, hostname=hostname)

    client_result = run_command(["hyprctl", "clients", "-j"])
    try:
        clients = summarize_clients(str(client_result.get("output", ""))) if client_result.get("status") == "ok" else {
            "total": 0,
            "applications": [],
            "workspaces": {},
        }
    except (json.JSONDecodeError, TypeError, AttributeError):
        clients = {"total": 0, "applications": [], "workspaces": {}}
    clients["collectionStatus"] = client_result.get("status")

    plugin_result = run_command(["omarchy", "plugin", "list", "--json"])
    plugins = [
        {
            "id": str(plugin.get("id", "")),
            "name": str(plugin.get("name", "")),
            "version": str(plugin.get("version", "")),
            "enabled": plugin.get("enabled") is True,
            "firstParty": plugin.get("firstParty") is True,
            "kinds": [str(kind) for kind in plugin.get("kinds", [])] if isinstance(plugin.get("kinds"), list) else [],
        }
        for plugin in _safe_json_list(plugin_result)
        if plugin.get("id")
    ]

    monitor_result = run_command(["hyprctl", "monitors", "-j"])
    monitors = [
        {
            "width": monitor.get("width"),
            "height": monitor.get("height"),
            "refreshRate": monitor.get("refreshRate"),
            "scale": monitor.get("scale"),
            "transform": monitor.get("transform"),
            "focused": monitor.get("focused") is True,
            "workspace": (monitor.get("activeWorkspace") or {}).get("id")
            if isinstance(monitor.get("activeWorkspace"), dict)
            else None,
        }
        for monitor in _safe_json_list(monitor_result)
    ]

    return {
        "capturedAt": _now(),
        "shell": shell,
        "clients": clients,
        "plugins": plugins,
        "pluginCollectionStatus": plugin_result.get("status"),
        "monitors": monitors,
        "monitorCollectionStatus": monitor_result.get("status"),
        "probes": probes,
    }


def _write_private(path: Path, content: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent, text=True)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def start_trace(state_dir: Path, *, snapshot: dict[str, object] | None = None) -> dict[str, object]:
    baseline = snapshot or collect_snapshot()
    state_path = Path(state_dir) / "recording.json"
    _write_private(state_path, json.dumps(baseline, indent=2, sort_keys=True) + "\n")
    return {"status": "recording", "startedAt": baseline.get("capturedAt", _now())}


def collect_logs() -> str:
    omarchy_path = os.environ.get("OMARCHY_PATH", "/usr/share/omarchy").rstrip("/")
    commands = [
        ["quickshell", "--no-color", "log", "-p", f"{omarchy_path}/shell", "--any-display", "--tail", "150", "--log-times"],
        ["journalctl", "-t", "omarchy-shell", "-n", "150", "--no-pager", "--quiet"],
    ]
    sections = []
    for command in commands:
        result = run_command(command, timeout=5)
        if result.get("output"):
            sections.append(f"$ {' '.join(command)}\n{result['output']}")
    return "\n\n".join(sections)


def finish_trace(
    state_dir: Path,
    report_dir: Path,
    *,
    snapshot: dict[str, object] | None = None,
    logs: str | None = None,
    identity: tuple[str, str, str] | None = None,
    include_logs: bool = False,
) -> dict[str, object]:
    state_path = Path(state_dir) / "recording.json"
    if not state_path.exists():
        raise FileNotFoundError("No OmaTrace recording is active")
    before = json.loads(state_path.read_text(encoding="utf-8"))
    after = snapshot or collect_snapshot()
    home, username, hostname = identity or _identity()
    markdown, summary = build_report(
        before,
        after,
        logs=(collect_logs() if include_logs else None) if logs is None else logs,
        home=home,
        username=username,
        hostname=hostname,
    )
    stamp = str(after.get("capturedAt", _now())).replace("-", "").replace(":", "")
    report_path = Path(report_dir) / f"omatrace-{stamp}.md"
    _write_private(report_path, markdown)
    state_path.unlink()
    return {"status": "ready", "reportPath": str(report_path), **summary}


def trace_status(state_dir: Path) -> dict[str, object]:
    recording_path = Path(state_dir) / "recording.json"
    if recording_path.exists():
        try:
            recording = json.loads(recording_path.read_text(encoding="utf-8"))
            return {"status": "recording", "startedAt": recording.get("capturedAt", "unknown")}
        except (json.JSONDecodeError, OSError):
            return {"status": "error", "message": "The active trace state is unreadable"}
    latest_path = Path(state_dir) / "latest.json"
    if latest_path.exists():
        try:
            return json.loads(latest_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
    return {"status": "idle"}


def cancel_trace(state_dir: Path) -> dict[str, object]:
    for name in ("recording.json", "latest.json"):
        (Path(state_dir) / name).unlink(missing_ok=True)
    return {"status": "idle"}


def copy_report(path: Path) -> dict[str, object]:
    try:
        content = Path(path).read_text(encoding="utf-8")
        result = subprocess.run(["wl-copy"], input=content, text=True, capture_output=True, timeout=3, check=False)
    except FileNotFoundError:
        return {"status": "error", "message": "wl-copy is not installed"}
    except OSError as error:
        return {"status": "error", "message": str(error)}
    if result.returncode != 0:
        return {"status": "error", "message": result.stderr.strip() or "Clipboard copy failed"}
    return {"status": "copied", "reportPath": str(path)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("start", "status", "cancel"):
        subparsers.add_parser(command)
    finish_parser = subparsers.add_parser("finish")
    finish_parser.add_argument("--include-shell-logs", action="store_true")
    copy_parser = subparsers.add_parser("copy")
    copy_parser.add_argument("path", nargs="?")
    args = parser.parse_args(argv)

    state_home = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
    state_dir = state_home / "omatrace"
    result: dict[str, object]
    try:
        if args.command == "start":
            current = trace_status(state_dir)
            result = current if current.get("status") == "recording" else start_trace(state_dir)
        elif args.command == "finish":
            result = finish_trace(state_dir, state_dir / "reports", include_logs=args.include_shell_logs)
            _write_private(state_dir / "latest.json", json.dumps(result, sort_keys=True) + "\n")
        elif args.command == "status":
            result = trace_status(state_dir)
        elif args.command == "cancel":
            result = cancel_trace(state_dir)
        else:
            current = trace_status(state_dir)
            report_path = args.path or current.get("reportPath")
            if not report_path:
                raise FileNotFoundError("No OmaTrace report is available")
            result = copy_report(Path(str(report_path)))
    except (FileNotFoundError, json.JSONDecodeError, OSError, ValueError) as error:
        home, username, hostname = _identity()
        message = redact(str(error), home=home, username=username, hostname=hostname)
        result = {"status": "error", "message": message}

    print(json.dumps(result, separators=(",", ":")))
    return 0 if result.get("status") != "error" else 1


if __name__ == "__main__":
    sys.exit(main())
