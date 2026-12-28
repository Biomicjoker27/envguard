"""Configuration loading, default generation, and path matching for EnvGuard.

Configuration is stored as YAML (or JSON) and supports cross-platform path
expansion (``~`` and ``$ENV_VAR``). This module is intentionally free of any
monitoring/UI concerns so it can be unit-tested in isolation.
"""

from __future__ import annotations

import fnmatch
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Canonical default location for the user configuration file.
DEFAULT_CONFIG_PATH = Path.home() / ".envguard" / "config.yaml"

# Directories we never want to observe or flag, regardless of user config.
DEFAULT_IGNORE_GLOBS: list[str] = [
    "**/node_modules/**",
    "**/.venv/**",
    "**/venv/**",
    "**/env/**",
    "**/.git/**",
    "**/__pycache__/**",
    "**/site-packages/**",
    "**/.tox/**",
    "**/.mypy_cache/**",
    "**/.ruff_cache/**",
]

# Processes considered safe to touch watched secrets during normal development.
# Matching is case-insensitive and extension-tolerant.
DEFAULT_ALLOWLIST: list[str] = [
    "code", "code.exe", "Code",
    "python", "python3", "python.exe",
    "node", "node.exe",
    "git", "git.exe",
    "iterm2", "Terminal", "WindowsTerminal", "explorer",
]


def _browser_credential_paths() -> list[str]:
    """Return browser credential/profile globs appropriate for the current OS."""
    platform = sys.platform
    paths: list[str] = []
    if platform.startswith("darwin"):
        paths.extend([
            "~/Library/Application Support/Google/Chrome/Default/**",
            "~/Library/Application Support/Firefox/Profiles/**",
            "~/Library/Application Support/Safari/**",
            "~/Library/Cookies/**",
            "~/Library/Keychains/**",
        ])
    elif platform.startswith("win"):
        local = os.environ.get("LOCALAPPDATA", "~")
        appdata = os.environ.get("APPDATA", "~")
        paths.extend([
            f"{local}/Google/Chrome/User Data/Default/**",
            f"{local}/Microsoft/Edge/User Data/Default/**",
            f"{appdata}/Mozilla/Firefox/Profiles/**",
            f"{appdata}/Docker/content_share/**",
        ])
    else:
        paths.extend([
            "~/.config/google-chrome/Default/**",
            "~/.config/chromium/Default/**",
            "~/.config/firefox/profiles/**",
            "~/.mozilla/firefox/profiles/**",
            "~/.config/vivaldi/Default/**",
            "~/.cache/mozilla/firefox/profiles/**",
        ])
    return paths


def default_config() -> dict[str, Any]:
    """Build the default configuration with sensible cross-platform presets."""
    watch_patterns: list[str] = [
        "**/.env",
        "**/.env.*",
        "**/.env.local",
        "**/.env.production",
        "**/.env.development",
        "~/.ssh/*",
        "~/.ssh/**",
        "~/.aws/credentials",
        "~/.aws/config",
        "~/.azure/accessTokens.json",
        "~/.config/gcloud/credentials.json",
        "~/.config/gh/hosts.yml",
        "~/.gnupg/*",
    ]
    watch_patterns.extend(_browser_credential_paths())

    return {
        "watch_patterns": watch_patterns,
        "ignore_globs": list(DEFAULT_IGNORE_GLOBS),
        "allowlist": list(DEFAULT_ALLOWLIST),
        "log_path": "~/.envguard/alerts.log",
        "polling_interval": 2.0,
        "enable_notifications": True,
        "scan_target": ".",
    }


@dataclass
class Config:
    """Runtime configuration consumed by the watcher, scanner, and notifier."""

    watch_patterns: list[str] = field(default_factory=list)
    ignore_globs: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_GLOBS))
    allowlist: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWLIST))
    log_path: str = field(default_factory=lambda: str(DEFAULT_CONFIG_PATH.parent / "alerts.log"))
    polling_interval: float = 2.0
    enable_notifications: bool = True
    scan_target: str = "."

    def matches_any_watch(self, path: str) -> bool:
        """Return ``True`` if *path* matches any configured watch glob."""
        normalized = os.path.normpath(os.path.expanduser(path))
        basename = os.path.basename(normalized)
        for pattern in self.watch_patterns:
            expanded = os.path.expanduser(pattern)
            if fnmatch.fnmatch(normalized, expanded) or fnmatch.fnmatch(basename, expanded):
                return True
            leaf = expanded
            while leaf.startswith("**/") or leaf.startswith("*/"):
                leaf = leaf.split("/", 1)[1]
            if leaf and fnmatch.fnmatch(basename, leaf):
                return True
        return False

    def is_ignored(self, path: str) -> bool:
        """Return ``True`` if *path* should be excluded from monitoring."""
        normalized = os.path.normpath(os.path.expanduser(path))
        parts = {p for p in normalized.replace("\\", "/").split("/") if p}
        for glob_pattern in self.ignore_globs:
            expanded = os.path.expanduser(glob_pattern)
            if fnmatch.fnmatch(normalized, expanded):
                return True
