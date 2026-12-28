"""Cross-platform autostart registration for EnvGuard.

Registers EnvGuard to run automatically in the background whenever the user
logs in, without needing to keep a terminal open:

* **Windows**: Creates a scheduled task named ``EnvGuard`` via Task Scheduler
  (``schtasks``) configured with ``/SC ONLOGON /RL HIGHEST`` so it runs
  silently with Administrator privileges (no UAC prompt at login), allowing
  ``psutil`` to reliably attribute processes touching watched secrets.
* **macOS**: Installs a user LaunchAgent plist under
  ``~/Library/LaunchAgents/com.envguard.watcher.plist``.
* **Linux**: Installs a systemd user unit under
  ``~/.config/systemd/user/envguard.service``.
"""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from pathlib import Path

from .config import DEFAULT_CONFIG_PATH, save_default_config

_SYSTEM = platform.system()
_APP_LABEL = "com.envguard.watcher"
_WINDOWS_TASK_NAME = "EnvGuard"


def _resolve_envguard_command() -> list[str]:
    """Return the command list used to invoke ``envguard watch --quiet``."""
    exe = shutil.which("envguard")
    if exe:
        return [exe, "watch", "--quiet"]
    return [sys.executable, "-m", "envguard.cli", "watch", "--quiet"]


def _format_windows_tr(cmd: list[str]) -> str:
    """Format a command list for ``schtasks /TR``."""
    parts = [f'"{p}"' if " " in p else p for p in cmd]
    return " ".join(parts)


def _macos_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{_APP_LABEL}.plist"


def _linux_service_path() -> Path:
    return Path.home() / ".config" / "systemd" / "user" / "envguard.service"


def get_autostart_path() -> Path:
    """Return the OS-specific autostart entry path/identifier."""
    if _SYSTEM == "Windows":
        return Path(f"TaskScheduler:\\{_WINDOWS_TASK_NAME}")
    if _SYSTEM == "Darwin":
        return _macos_plist_path()
    return _linux_service_path()


def ensure_config_exists(config_path: Path | None = None) -> Path:
    """Create the default configuration file if it does not already exist."""
    path = Path(config_path or DEFAULT_CONFIG_PATH).expanduser()
    if not path.exists():
        return save_default_config(path)
    return path


def install_autostart(start_now: bool = True) -> tuple[Path, str]:
    """Install the OS autostart entry and optionally start watching immediately.

    On Windows this registers a Task Scheduler task with ``/RL HIGHEST`` so
    EnvGuard always runs with Administrator privileges on login. That requires
    running ``envguard autostart install`` once from an elevated (Administrator)
    Command Prompt.

    Returns ``(entry_path, message)``.
    """
    ensure_config_exists()
    cmd = _resolve_envguard_command()
    entry = get_autostart_path()

    if _SYSTEM == "Windows":
        tr = _format_windows_tr(cmd)
        create_cmd = [
            "schtasks", "/Create",
            "/TN", _WINDOWS_TASK_NAME,
            "/TR", tr,
            "/SC", "ONLOGON",
            "/RL", "HIGHEST",
            "/F",
        ]
        result = subprocess.run(create_cmd, capture_output=True, text=True)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise PermissionError(
                "Could not register the elevated Windows scheduled task. "
                "Please open Command Prompt as Administrator and re-run "
                "'envguard autostart install'."
                + (f" ({detail})" if detail else "")
            )
        if start_now:
            subprocess.run(["schtasks", "/Run", "/TN", _WINDOWS_TASK_NAME], check=False)
        return entry, f"Installed elevated Windows Task Scheduler task '{_WINDOWS_TASK_NAME}' (runs at logon with highest privileges)."

    entry.parent.mkdir(parents=True, exist_ok=True)

    if _SYSTEM == "Darwin":
        args_xml = "\n".join(f"        <string>{part}</string>" for part in cmd)
        plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{_APP_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>
"""
        entry.write_text(plist, encoding="utf-8")
        if start_now:
            subprocess.run(["launchctl", "load", str(entry)], check=False)
        return entry, f"Installed macOS LaunchAgent at {entry}"

    # Linux (systemd --user)
    exec_start = " ".join(f'"{part}"' if " " in part else part for part in cmd)
    unit = f"""[Unit]
Description=EnvGuard secret file monitor
After=default.target

[Service]
Type=simple
ExecStart={exec_start}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""
    entry.write_text(unit, encoding="utf-8")
    if start_now:
        subprocess.run(["systemctl", "--user", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "--user", "enable", "--now", "envguard.service"], check=False)
    return entry, f"Installed systemd user unit at {entry}"


def uninstall_autostart() -> tuple[Path, bool]:
    """Remove the OS autostart entry if present. Returns ``(entry_path, removed)``."""
    entry = get_autostart_path()
    if _SYSTEM == "Windows":
        subprocess.run(["schtasks", "/End", "/TN", _WINDOWS_TASK_NAME], capture_output=True)
        res = subprocess.run(
            ["schtasks", "/Delete", "/TN", _WINDOWS_TASK_NAME, "/F"],
            capture_output=True,
            text=True,
        )
        return entry, res.returncode == 0

    if _SYSTEM == "Darwin" and entry.exists():
        subprocess.run(["launchctl", "unload", str(entry)], check=False)
    elif _SYSTEM not in {"Windows", "Darwin"} and entry.exists():
        subprocess.run(["systemctl", "--user", "disable", "--now", "envguard.service"], check=False)

    if entry.exists():
        entry.unlink()
        return entry, True
    return entry, False


def autostart_status() -> dict[str, str | bool]:
    """Return a status dictionary describing autostart configuration."""
    entry = get_autostart_path()
    if _SYSTEM == "Windows":
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", _WINDOWS_TASK_NAME],
            capture_output=True,
            text=True,
        )
        enabled = res.returncode == 0
    else:
        enabled = entry.exists()
    return {
        "os": _SYSTEM,
        "enabled": enabled,
        "path": str(entry),
        "command": " ".join(_resolve_envguard_command()),
    }
