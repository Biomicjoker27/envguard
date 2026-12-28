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
    # Noisy browser runtime/cache churn (avoids constant alerts during normal browsing).
    "**/Google/Chrome/User Data/Default/Local Storage/**",
    "**/Google/Chrome/User Data/Default/Secure Preferences*",
    "**/Google/Chrome/User Data/Default/Cache/**",
    "**/Google/Chrome/User Data/Default/Code Cache/**",
    "**/Google/Chrome/User Data/Default/GPUCache/**",
    "**/Google/Chrome/User Data/Default/Sessions/**",
    "**/Google/Chrome/User Data/Default/Network/**",
    "**/Google/Chrome/User Data/Default/Cookies*",
    "**/Google/Chrome/User Data/Default/TransportSecurity*",
    "**/Google/Chrome/User Data/Default/Reporting and NEL*",
    "**/Microsoft/Edge/User Data/Default/Local Storage/**",
    "**/Microsoft/Edge/User Data/Default/Cache/**",
    "**/Microsoft/Edge/User Data/Default/Code Cache/**",
]

# Processes considered safe to touch watched secrets during normal development.
# Matching is case-insensitive and extension-tolerant.
DEFAULT_ALLOWLIST: list[str] = [
    "code", "code.exe", "Code",
    "python", "python3", "python.exe",
    "node", "node.exe",
    "git", "git.exe",
    "iterm2", "Terminal", "WindowsTerminal", "explorer",
    "chrome", "chrome.exe",
    "msedge", "msedge.exe",
    "firefox", "firefox.exe",
    "antitheftd", "antitheftd.exe",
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

            leaf = expanded.split("/")[-1].strip("*")
            if leaf and leaf in parts:
                return True
        return False

    def resolve_watch_roots(self) -> list[str]:
        """Derive directories the filesystem observer must watch from the patterns."""
        roots: set[str] = set()
        for pattern in self.watch_patterns:
            expanded = os.path.expanduser(pattern)
            if "**" in expanded:
                base = expanded.split("**", 1)[0].rstrip("/\\") or os.curdir
            else:
                base = os.path.dirname(expanded) or os.curdir
            roots.add(os.path.normpath(base))
        filtered = [r for r in roots if not self.is_ignored(r)]
        return filtered


def expand_paths(config: dict[str, Any]) -> dict[str, Any]:
    """Recursively expand ``~`` and environment variables in string values."""
    result: dict[str, Any] = {}
    for key, value in config.items():
        if isinstance(value, str):
            result[key] = os.path.expandvars(os.path.expanduser(value))
        elif isinstance(value, list):
            result[key] = [
                os.path.expandvars(os.path.expanduser(v)) if isinstance(v, str) else v for v in value
            ]
        elif isinstance(value, dict):
            result[key] = expand_paths(value)
        else:
            result[key] = value
    return result


def _read_raw(path: Path) -> dict[str, Any]:
    """Read a YAML or JSON config file and return a plain dict."""
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(raw)
    try:
        import yaml  # type: ignore
    except ImportError as exc:  # pragma: no cover - PyYAML is a declared dependency
        raise RuntimeError(
            "PyYAML is required to read YAML config files. Install dependencies with 'pip install -e .'."
        ) from exc
    data = yaml.safe_load(raw)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Config file {path} must contain a mapping at the top level.")
    return data


def save_default_config(path: Path) -> Path:
    """Write a fresh default configuration to *path* and return the path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = default_config()
    if path.suffix.lower() == ".json":
        path.write_text(json.dumps(data, indent=2, sort_keys=False), encoding="utf-8")
    else:
        try:
            import yaml  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("PyYAML is required to write a YAML config file.") from exc
        path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
    return path


def load_config(path: str | os.PathLike[str] | None = None) -> Config:
    """Load configuration from *path* (YAML/JSON), applying path expansion."""
    cfg_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    if cfg_path.exists():
        data = _read_raw(cfg_path)
    else:
        if path is not None:
            raise FileNotFoundError(f"Config file not found: {cfg_path}")
        data = default_config()

    data = expand_paths(data)
    known = {f.name for f in Config.__dataclass_fields__.values()}
    filtered = {k: v for k, v in data.items() if k in known}
    return Config(**filtered)
