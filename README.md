# ??? EnvGuard

**Cross-platform CLI that monitors your sensitive local files for unauthorized access - and alerts you instantly.**

EnvGuard watches `.env` files, SSH keys, cloud credentials, and browser profile
directories for unauthorized access, modification, or suspicious reads. When a
process that is *not* on your allowlist touches a watched secret, EnvGuard fires
a native desktop notification, prints a color-coded terminal alert, and appends a
structured JSON audit record.

> Alternative name: **SecretSentry**

## ?? Problem statement

Secrets leak from local files long before they leak to the internet. A rogue
script, a compromised dependency, or an editor running a plugin can read your
`.env`, SSH private keys, or cloud credentials without changing anything on
disk - and the filesystem never tells you. Existing tools either watch the file
*system* (blind to pure reads) or scan *at rest* (blind to live activity).
EnvGuard pairs real-time file events with process attribution so you can see
**which** process touched **which** secret.

## ? Features

![status](https://img.shields.io/badge/status-beta-yellow)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![license](https://img.shields.io/badge/license-MIT-green)
![deps](https://img.shields.io/badge/runtime-deps-light-brightgreen)

- **Configurable watchlist** - glob patterns (`**/.env*`, `~/.ssh/*`) with safe-directory ignores (`node_modules`, `.venv`, `.git`).
- **Trusted-process allowlist** - `code`, `python`, `node`, `git`, etc., so normal dev work never false-alarms.
- **Real-time monitoring** - `watchdog` for create/modify/delete/move events.
- **Process attribution** - `psutil` inspects open file handles to report the offending process name, PID, and parent.
- **Read-detection fallback** - polling + handle inspection catches reads that leave no filesystem event.
- **Instant alerts** - native desktop notifications (`plyer`) + rich color-coded terminal output.
- **Structured audit log** - JSON lines to `~/.envguard/alerts.log`.
- **One-shot scan** - finds exposed `.env` files, bad permissions, and missing `.gitignore` entries.
- **Zero bloat** - five focused modules, CLI via `argparse`.

## ??? Architecture
