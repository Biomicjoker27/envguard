"""EnvGuard command-line interface.

Subcommands:
    envguard init   - create a default configuration file
    envguard watch  - start the real-time monitoring daemon
    envguard scan   - one-time static security audit
    envguard logs   - display recent alerts from the audit log
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __app_name__, __version__
from .autostart import autostart_status, install_autostart, uninstall_autostart
from .config import DEFAULT_CONFIG_PATH, load_config, save_default_config
from .notifier import Notifier
from .scanner import Scanner
from .watcher import EnvGuardWatcher


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envguard",
        description=f"{__app_name__} - monitor sensitive local files for unauthorized access.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="Create a default configuration file.")
    init_p.add_argument("--path", default=str(DEFAULT_CONFIG_PATH), help="Destination config path.")
    init_p.add_argument("--json", action="store_true", help="Write JSON instead of YAML.")

    watch_p = sub.add_parser("watch", help="Start real-time file monitoring.")
    watch_p.add_argument("-c", "--config", default=None, help="Path to a config file.")
    watch_p.add_argument("--no-notify", action="store_true", help="Disable desktop notifications.")
    watch_p.add_argument("--quiet", action="store_true", help="Only log to file; suppress terminal alerts.")

    scan_p = sub.add_parser("scan", help="One-time audit for exposed secrets and bad permissions.")
    scan_p.add_argument("target", nargs="?", default=None, help="Directory to scan.")
    scan_p.add_argument("-c", "--config", default=None, help="Path to a config file.")
    scan_p.add_argument("--ssh-dir", default="~/.ssh", help="Also audit this SSH directory.")

    logs_p = sub.add_parser("logs", help="Display recent alerts from the audit log.")
    logs_p.add_argument("-n", "--limit", type=int, default=20, help="Maximum number of alerts to show.")
    logs_p.add_argument("-c", "--config", default=None, help="Path to a config file.")

    auto_p = sub.add_parser("autostart", help="Configure EnvGuard to run automatically on login (elevated on Windows).")
    auto_sub = auto_p.add_subparsers(dest="autostart_action", required=True)
    auto_install = auto_sub.add_parser("install", help="Enable auto-run on login and start watching now.")
    auto_install.add_argument("--no-start", action="store_true", help="Install startup entry without starting immediately.")
    auto_sub.add_parser("uninstall", help="Disable auto-run on login.")
    auto_sub.add_parser("status", help="Show whether auto-run is currently enabled.")

    return parser


def _cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.path).expanduser()
    if args.json and dest.suffix.lower() != ".json":
        dest = dest.with_suffix(".json")
    path = save_default_config(dest)
    print(f"[envguard] Default configuration written to: {path}")
    print("[envguard] Review and adjust the watch patterns, allowlist, and ignore globs.")
    return 0


def _cmd_watch(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    if args.no_notify:
        config.enable_notifications = False
    notifier = Notifier(config, quiet=args.quiet)
    watcher = EnvGuardWatcher(config, notifier)

    roots = config.resolve_watch_roots()
    print(f"[envguard] Watching {len(roots)} root(s):")
    for root in roots:
        print(f"    - {root}")
    print("[envguard] Press Ctrl+C to stop.")
    try:
        watcher.run()
    except KeyboardInterrupt:
        watcher.stop()
        print("\n[envguard] Stopped.")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    config = load_config(args.config) if args.config else None
    target = args.target or (getattr(config, "scan_target", ".") if config else ".")
    scanner = Scanner(target)

    findings = scanner.scan()
    findings.extend(scanner.scan_ssh_dir(args.ssh_dir))

    if not findings:
        print(f"[envguard] No issues found scanning: {target}")
        return 0

    try:
        from rich.console import Console  # type: ignore
        from rich.table import Table  # type: ignore

        table = Table(title=f"EnvGuard scan - {target}")
        table.add_column("Severity", style="bold")
        table.add_column("Category")
        table.add_column("Path")
        table.add_column("Message")
        for f in findings:
            color = {"critical": "red", "warning": "yellow", "info": "cyan"}.get(f.severity, "white")
            table.add_row(f"[{color}]{f.severity}[/{color}]", f.category, f.path, f.message)
        Console().print(table)
    except ImportError:
        for f in findings:
            print(f"{f.severity.upper():8} {f.category:14} {f.path} - {f.message}")

    print(f"\n[envguard] {len(findings)} finding(s).")
    return 1 if any(f.severity == "critical" for f in findings) else 0


def _cmd_logs(args: argparse.Namespace) -> int:
    config = load_config(args.config) if args.config else None
    log_path = Path(config.log_path if config else Path.home() / ".envguard" / "alerts.log")
    if not log_path.exists():
        print(f"[envguard] No alerts log found at: {log_path}")
        return 0

    import json

    rows = []
    with log_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    rows = rows[-args.limit:]
    if not rows:
        print(f"[envguard] Log is empty: {log_path}")
        return 0

    try:
        from rich.console import Console  # type: ignore
        from rich.table import Table  # type: ignore

        table = Table(title=f"Recent EnvGuard alerts ({len(rows)})")
        table.add_column("Time")
        table.add_column("Severity", style="bold")
        table.add_column("Event")
        table.add_column("Process")
        table.add_column("PID")
        table.add_column("File")
        for r in rows:
            table.add_row(
                r.get("timestamp", ""),
                r.get("severity", ""),
                r.get("event_type", ""),
                r.get("process_name", ""),
                str(r.get("pid", "")),
                r.get("file_path", ""),
            )
        Console().print(table)
    except ImportError:
        for r in rows:
            print(f"{r.get('timestamp','')} {r.get('severity','').upper():8} "
                  f"{r.get('event_type','')} {r.get('process_name','')} "
                  f"(pid {r.get('pid','')}) {r.get('file_path','')}")
    return 0


def _cmd_autostart(args: argparse.Namespace) -> int:
    action = args.autostart_action
    if action == "install":
        _, message = install_autostart(start_now=not args.no_start)
        print(f"[envguard] {message}")
        if not args.no_start:
            print("[envguard] Background watcher started. You will receive alerts automatically.")
        return 0
    if action == "uninstall":
        entry, removed = uninstall_autostart()
        if removed:
            print(f"[envguard] Removed autostart entry: {entry}")
        else:
            print(f"[envguard] No autostart entry found at: {entry}")
        return 0
    if action == "status":
        status = autostart_status()
        state = "enabled" if status["enabled"] else "disabled"
        print(f"[envguard] Autostart is {state} ({status['os']}).")
        print(f"    Path:    {status['path']}")
        print(f"    Command: {status['command']}")
        return 0
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "watch":
            return _cmd_watch(args)
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "logs":
            return _cmd_logs(args)
        if args.command == "autostart":
            return _cmd_autostart(args)
    except PermissionError as exc:
        print(f"[envguard] {exc}", file=sys.stderr)
        return 3
    except FileNotFoundError as exc:
        print(f"[envguard] {exc}", file=sys.stderr)
        print("[envguard] Run 'envguard init' first to generate a configuration.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
