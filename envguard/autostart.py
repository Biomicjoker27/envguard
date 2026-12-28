"""Cross-platform autostart registration for EnvGuard.

Registers EnvGuard to run automatically in the background whenever the user
logs in, without needing to keep a terminal open:

* **Windows**: Creates a silent launcher script in the user's Startup folder
  (``%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\envguard.vbs``)
  that launches ``envguard watch --quiet`` with no visible console window.
* **macOS**: Installs a user LaunchAgent plist under
  ``~/Library/LaunchAgents/com.envguard.watcher.plist``.
* **Linux**: Installs a systemd user unit under
  ``~/.config/systemd/user/envguard.service``.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

from .config import DEFAULT_CONFIG_PATH, save_default_config

_SYSTEM = platform.system()
_APP_LABEL = "com.envguard.watcher"


def _resolve_envguard_command() -> list[str]:
    """Return the command list used to invoke ``envguard watch --quiet``."""
    exe = shutil.which("envguard")
    if exe:
        return [exe, "watch", "--quiet"]
    return [sys.executable, "-m", "envguard.cli", "watch", "--quiet"]


def _windows_startup_path() -> Path:
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "envguard.vbs"
    return Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "envguard.vbs"


def _macos_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{_APP_LABEL}.plist"


def _linux_service_path() -> Path:
    return Path.home() / ".config" / "systemd" / "user" / "envguard.service"


def get_autostart_path() -> Path:
    """Return the OS-specific autostart entry path."""
    if _SYSTEM == "Windows":
        return _windows_startup_path()
    if _SYSTEM == "Darwin":
        return _macos_plist_path()
    return _linux_service_path()


def ensure_config_exists(config_path: Path | None = None) -> Path:
    """Create the default configuration file if it does not already exist."""
    path = Path(config_path or DEFAULT_CONFIG_PATH).expanduser()
    if not path.exists():
        return save_default_config(path)
    return path


def start_background() -> None:
    """Spawn ``envguard watch --quiet`` detached in the background."""
    cmd = _resolve_envguard_command()
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if _SYSTEM == "Windows":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        kwargs["creationflags"] = creationflags
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(cmd, **kwargs)


def install_autostart(start_now: bool = True) -> tuple[Path, str]:
    """Install the OS autostart entry and optionally start watching immediately.

    Returns ``(entry_path, message)``.
    """
    ensure_config_exists()
    cmd = _resolve_envguard_command()
    entry = get_autostart_path()
    entry.parent.mkdir(parents=True, exist_ok=True)

    if _SYSTEM == "Windows":
        # VBScript launches the command silently (window style 0 = hidden).
        escaped = " ".join(f'"{part}"' if " " in part else part for part in cmd)
        vbs_escaped = escaped.replace('"', '""')
        script = (
            'Set WshShell = CreateObject("WScript.Shell")\n'
            f'WshShell.Run "{vbs_escaped}", 0, False\n'
        )
        entry.write_text(script, encoding="utf-8")
        if start_now:
            start_background()
        return entry, f"Installed Windows startup launcher at {entry}"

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
    return {
        "os": _SYSTEM,
        "enabled": entry.exists(),
        "path": str(entry),
        "command": " ".join(_resolve_envguard_command()),
    }
