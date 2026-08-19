# OmaTrace

A privacy-safe black box for Omarchy Quattro.

Start a trace, reproduce a desktop problem, and finish. OmaTrace compares the before-and-after state and writes a local Markdown report that is ready to review and paste into an issue.

![OmaTrace interface](preview.png)

## Why

A useful bug report usually exposes too much: window titles, hostnames, home paths, IP addresses, tokens, or raw configuration. OmaTrace takes the opposite approach:

- It collects only a fixed allowlist of diagnostic facts.
- It excludes sensitive fields before they reach the report.
- It redacts common private values as defense in depth.
- It refuses to export if its redaction self-check finds a surviving private value.
- It never uploads anything.

## Features

- Native Omarchy bar widget and keyboard-friendly panel.
- Before-and-after shell, window, workspace, plugin, and monitor snapshots.
- Omarchy, Hyprland, Quickshell, and kernel version facts.
- Clear change summary instead of an invented health score.
- Local Markdown reports with mode `0600`.
- One-click clipboard copy after a clean self-check.
- Optional recent shell logs; off by default.
- No account, API key, daemon, network access, sudo, or install hook.

## Install

```bash
omarchy plugin add https://github.com/jonnyace/omatrace.git --enable --yes
```

OmaTrace uses only tools present on a standard Omarchy installation: Python 3, Hyprland, Quickshell, `journalctl`, and `wl-copy`. Missing diagnostic commands are reported as unavailable instead of causing the trace to fail.

## Use

1. Click the OmaTrace shield in the bar.
2. Select **Start trace**.
3. Reproduce the problem.
4. Open OmaTrace and select **Finish trace**.
5. Review the generated report, then copy or open it.

Keyboard controls:

- `S`: start a trace.
- `F`: finish the active trace.
- `C`: copy a finished report.
- Arrow keys: move between actions.
- Enter: activate the selected action.
- Escape: close the panel.

Reports are stored under:

```text
${XDG_STATE_HOME:-$HOME/.local/state}/omatrace/reports/
```

### CLI

The panel calls the same small local helper that you can use directly:

```bash
python3 omatrace.py start
python3 omatrace.py status
python3 omatrace.py finish
python3 omatrace.py copy
python3 omatrace.py cancel
```

Recent shell logs are deliberately excluded by default. Include them only when needed:

```bash
python3 omatrace.py finish --include-shell-logs
```

## Privacy model

OmaTrace never collects:

- Window titles or active-window text.
- Workspace names or monitor names.
- Environment variables.
- Clipboard or shell history.
- Browser, calendar, keyring, password-manager, SSH, or GPG data.
- Raw Omarchy or Hyprland configuration contents.
- SSIDs, Wi-Fi credentials, or full network configuration.

The report redacts discovered home, user, and host values plus email addresses, IPv4 addresses, MAC addresses, authorization headers, common secret assignments, private-key blocks, and recognizable provider tokens.

This is defense in depth, not a promise that arbitrary text is safe. Review every report before sharing it. If the self-check sees a known private value after redaction, export stops.

## Remove

```bash
omarchy plugin remove jonnyace.omatrace --yes
```

Reports remain in the state directory so removal never destroys a user's diagnostic record. Delete that directory manually if you no longer want the reports.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile omatrace.py
omarchy plugin validate .
qmllint -I "$OMARCHY_PATH/shell" BarWidget.qml Panel.qml
```

No dependencies are installed by the plugin.

## License

MIT
