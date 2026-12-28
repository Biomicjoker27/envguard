"""Alerting: structured audit logging, rich terminal alerts, desktop notifications.

All three notification channels are intentionally defensive. Missing optional
dependencies (e.g. ``plyer`` on headless Linux) degrade gracefully instead of
crashing the watcher loop.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class Alert:
    """A single security alert raised for a watched-file event."""

    timestamp: str
    file_path: str
    event_type: str
    process_name: str
    pid: int
    parent_process: str
    severity: str
    message: str


class Notifier:
    """Central alert dispatcher: log, print, and (optionally) notify the desktop."""

    def __init__(self, config: Any, *, quiet: bool = False) -> None:
        self.config = config
        self.quiet = quiet
        self._console = None  # lazily imported rich console

    def _log_path(self) -> Path:
        return Path(self.config.log_path).expanduser()

    def log_alert(self, alert: Alert) -> None:
        """Append a structured JSON line to the audit log (creates dirs if needed)."""
        try:
            log_path = self._log_path()
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(alert), ensure_ascii=False) + "\n")
        except OSError:
            # Never let a logging failure (e.g. unwritable home) break monitoring.
            pass

    def _get_console(self) -> Any:
        if self._console is None:
            try:
                from rich.console import Console  # type: ignore
            except ImportError:  # pragma: no cover - rich is a declared dependency
                self._console = False
                return None
            self._console = Console()
        return self._console or None

    _SEVERITY_STYLE = {
        "critical": "bold white on red",
        "warning": "bold yellow",
        "info": "cyan",
    }

    def print_alert(self, alert: Alert) -> None:
        """Print a color-coded alert to the terminal via rich."""
        if self.quiet:
            return
        console = self._get_console()
        style = self._SEVERITY_STYLE.get(alert.severity, "white")
        if console is None:
            print(f"[{alert.severity}] {alert.message} ({alert.file_path})", file=sys.stderr)
            return
        console.print(
            f"[{style}]? ENVGUARD ALERT[/{style}] "
            f"[{alert.severity}] {alert.message}[/{alert.severity}]"
        )
        console.print(
            f"    file: [bold]{alert.file_path}[/bold]\n"
            f"    event: [bold]{alert.event_type}[/bold]\n"
            f"    process: [bold]{alert.process_name}[/bold] (pid {alert.pid}) "
            f"parent: [bold]{alert.parent_process}[/bold]"
        )

    def notify_desktop(self, alert: Alert) -> bool:
        """Send a native OS desktop notification; returns True on success."""
        if not getattr(self.config, "enable_notifications", True):
            return False
        try:
            from plyer import notification  # type: ignore
        except ImportError:
            return False
        try:
            notification.notify(
                title="EnvGuard Security Alert",
                message=f"{alert.message}\n{alert.process_name} (pid {alert.pid}) -> {alert.file_path}",
                timeout=10,
            )
            return True
        except Exception:
            # Headless sessions, locked screens, or unsupported backends.
            return False

    def dispatch(
        self,
        *,
        file_path: str,
        event_type: str,
        process_name: str,
        pid: int,
        parent_process: str,
        severity: str,
        message: str,
    ) -> Alert:
        """Build, log, print, and notify a single alert, then return it."""
        alert = Alert(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            file_path=file_path,
            event_type=event_type,
            process_name=process_name,
            pid=pid,
            parent_process=parent_process,
            severity=severity,
            message=message,
        )
        self.log_alert(alert)
        self.print_alert(alert)
        self.notify_desktop(alert)
        return alert
