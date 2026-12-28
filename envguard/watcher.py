"""Real-time filesystem monitoring + psutil process attribution + allowlist filtering.

Architecture notes on OS-level limitations (important for users of this tool):

* ``watchdog`` uses platform file-event APIs: inotify (Linux), FSEvents
  (macOS) and ReadDirectoryChangesW (Windows). These report metadata changes
  (create/modify/delete/move/attrib) reliably.
* None of these APIs reliably emit an event for a plain read of a file by
  another process. A process can open and read a secret without changing its
  metadata, so a pure inotify/FSEvents watcher would be blind to it.
* True read interception requires kernel-level hooks (Linux auditd, Windows
  ETW/Sysmon, macOS endpoint security). Those need root/admin and are out of
  scope for a user-space tool.
* To close that gap, EnvGuard runs a polling fallback: a background thread
  periodically snapshots the mtime/size of watched secret files and, on change,
  attributes the file to the processes holding it open via psutil. This catches
  reads that leave no filesystem event, at the cost of a small latency window
  (configurable via polling_interval).

Process attribution uses psutil.Process.open_files(). psutil.AccessDenied is
expected and handled: on Linux, non-root users cannot inspect other users'
processes; we skip them rather than crashing the watcher loop.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import Config
from .notifier import Notifier


@dataclass
class ProcessInfo:
    """Attributed process that holds a handle to a watched path."""

    name: str
    pid: int
    parent_name: str
    parent_pid: int


def is_allowed_process(name: str, allowlist: list[str]) -> bool:
    """Return ``True`` if *name* matches any allowlist entry.

    Matching is case-insensitive and extension-tolerant: ``code.exe`` matches
    ``code``, and ``Code`` matches ``code``.
    """
    if not name:
        return False
    normalized = name.lower()
    base = normalized.rsplit(".", 1)[0] if "." in normalized else normalized
    for entry in allowlist:
        e = entry.lower()
        e_base = e.rsplit(".", 1)[0] if "." in e else e
        if normalized == e or base == e or normalized == e_base or base == e_base:
            return True
    return False


def find_processes_for_path(target: str) -> list[ProcessInfo]:
    """Return processes currently holding an open handle to *target*.

    Handles psutil.AccessDenied/NoSuchProcess gracefully so permission
    boundaries never crash the loop.
    """
    try:
        import psutil  # type: ignore
    except ImportError:  # pragma: no cover - psutil is a declared dependency
        return []

    norm_target = os.path.normpath(os.path.expanduser(target))
    found: list[ProcessInfo] = []

    for proc in psutil.process_iter(["pid", "name"]):
        try:
            info = proc.info
            name = info.get("name") or ""
            pid = info.get("pid")
            if not name or pid is None:
                continue

            parent_name, parent_pid = "", 0
            try:
                parent = proc.parent()
                if parent is not None:
                    parent_name = parent.name()
                    parent_pid = parent.pid
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass

            try:
                for open_file in proc.open_files():
                    open_path = os.path.normpath(open_file.path)
                    if open_path == norm_target:
                        found.append(ProcessInfo(name, pid, parent_name, parent_pid))
                        break
                    if os.path.isdir(norm_target) and open_path.startswith(norm_target + os.sep):
                        found.append(ProcessInfo(name, pid, parent_name, parent_pid))
                        break
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                continue
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

    return found


class EnvGuardWatcher:
    """Combines a watchdog observer with a polling fallback and process attribution."""

    def __init__(self, config: Config, notifier: Notifier) -> None:
        self.config = config
        self.notifier = notifier
        self._observer = None
        self._stop_flag = False
        self._poll_thread: Any = None

    def _handle_path(self, path: str, event_type: str) -> None:
        """Attribute a filesystem event and raise an alert if untrusted."""
        if not self.config.matches_any_watch(path):
            return
        if self.config.is_ignored(path):
            return

        processes = find_processes_for_path(path)
        suspects = [p for p in processes if not is_allowed_process(p.name, self.config.allowlist)]

        base = os.path.basename(path)
        if suspects:
            severity = "critical" if event_type in {"created", "modified", "deleted", "moved"} else "warning"
            for p in suspects:
                self.notifier.dispatch(
                    file_path=path,
                    event_type=event_type,
                    process_name=p.name,
                    pid=p.pid,
                    parent_process=p.parent_name,
                    severity=severity,
                    message=f"Untrusted process '{p.name}' (pid {p.pid}) touched secret '{base}'",
                )
        elif processes:
            p = processes[0]
            self.notifier.dispatch(
                file_path=path,
                event_type=event_type,
                process_name=p.name,
                pid=p.pid,
                parent_process=p.parent_name,
                severity="info",
                message=f"Allowlisted process '{p.name}' (pid {p.pid}) touched '{base}'",
            )
        else:
            # No process could be attributed. This happens when the file
            # handle was already closed by the time we inspected it, or when
            # psutil.open_files() raised AccessDenied (common on Windows
            # without admin privileges). The event still occurred on a
            # watched secret, so we log it as unattributed rather than
            # silently ignoring it.
            self.notifier.dispatch(
                file_path=path,
                event_type=event_type,
                process_name="unknown",
                pid=0,
                parent_process="unknown",
                severity="warning",
                message=f"Unattributed event on secret '{base}' (no process could be identified)",
            )

    def _snapshot_mtimes(self) -> dict[str, tuple[float, int]]:
        """Snapshot (mtime, size) for every currently-matched secret file."""
        snap: dict[str, tuple[float, int]] = {}
        for root in self.config.resolve_watch_roots():
            root_path = Path(root)
            if not root_path.exists():
                continue
            for dirpath, dirnames, filenames in os.walk(root_path):
                dirnames[:] = [d for d in dirnames if not self.config.is_ignored(os.path.join(dirpath, d))]
                for name in filenames:
                    full = os.path.join(dirpath, name)
                    if self.config.matches_any_watch(full) and not self.config.is_ignored(full):
                        try:
                            st = os.stat(full)
                            snap[full] = (st.st_mtime, st.st_size)
                        except OSError:
                            continue
        return snap

    def _polling_loop(self) -> None:
        """Background loop that detects changes (incl. pure reads) between events."""
        interval = max(0.5, float(getattr(self.config, "polling_interval", 2.0)))
        previous = self._snapshot_mtimes()
        while not self._stop_flag:
            time.sleep(interval)
            if self._stop_flag:
                break
            current = self._snapshot_mtimes()
            for path, meta in current.items():
                prev = previous.get(path)
                if prev != meta:
                    self._handle_path(path, "accessed")
            previous = current

    def start(self) -> None:
        """Start the watchdog observer and the polling fallback thread."""
        roots = self.config.resolve_watch_roots()
        if not roots:
            raise RuntimeError("No watch roots resolved from the current configuration.")

        try:
            from watchdog.events import FileSystemEventHandler  # type: ignore
            from watchdog.observers import Observer  # type: ignore
        except ImportError as exc:  # pragma: no cover - watchdog is a declared dependency
            raise RuntimeError("The 'watchdog' package is required to run `envguard watch`.") from exc

        class _Handler(FileSystemEventHandler):
            """Adapt watchdog events into EnvGuard's path-based handler."""

            def on_created(self, event):  # type: ignore[override]
                if not event.is_directory:
                    self._watcher._handle_path(event.src_path, "created")

            def on_modified(self, event):  # type: ignore[override]
                if not event.is_directory:
                    self._watcher._handle_path(event.src_path, "modified")

            def on_deleted(self, event):  # type: ignore[override]
                if not event.is_directory:
                    self._watcher._handle_path(event.src_path, "deleted")

            def on_moved(self, event):  # type: ignore[override]
                if not event.is_directory:
                    self._watcher._handle_path(event.dest_path, "moved")

            def on_closed(self, event):  # type: ignore[override]
                if not event.is_directory:
                    self._watcher._handle_path(event.src_path, "accessed")

        handler = _Handler()
        handler._watcher = self  # type: ignore[attr-defined]

        self._observer = Observer()
        for root in roots:
            root_path = Path(root)
            if root_path.exists():
                self._observer.schedule(handler, str(root_path), recursive=True)

        self._observer.start()

        import threading
        self._poll_thread = threading.Thread(target=self._polling_loop, name="envguard-poll", daemon=True)
        self._poll_thread.start()

    def run(self) -> None:
        """Start monitoring and block until interrupted (Ctrl+C / SIGTERM)."""
        self.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.stop()

    def stop(self) -> None:
        """Stop the observer and polling thread cleanly."""
        self._stop_flag = True
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=5)
            except Exception:
                pass
