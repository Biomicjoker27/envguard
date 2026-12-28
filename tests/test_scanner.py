"""Unit tests for the EnvGuard static scanner.

These exercise the scanner purely against the filesystem so they remain
deterministic and do not depend on psutil/watchdog/network access.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from envguard.scanner import Scanner, is_gitignored, is_world_readable


# POSIX permission bits are not honoured by os.chmod on Windows (it uses
# ACLs), so the permission tests only run on Linux/macOS.
_IS_POSIX = os.name != "nt"


def _write(path: Path, content: str = "SECRET=1\n", mode: int | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)
    return path


def test_finds_exposed_env_file(tmp_path: Path) -> None:
    """An exposed .env file should produce a gitignore critical finding."""
    env = _write(tmp_path / "app" / ".env")
    assert not is_gitignored(env)

    findings = Scanner(tmp_path).scan()
    categories = {f.category for f in findings}
    assert "gitignore" in categories
    assert any(f.path == str(env) for f in findings)


def test_ignored_env_is_not_flagged(tmp_path: Path) -> None:
    """A .env covered by .gitignore should not produce a gitignore finding."""
    env = _write(tmp_path / "app" / ".env")
    _write(tmp_path / ".gitignore", content=".env\n")
    assert is_gitignored(env)

    findings = Scanner(tmp_path).scan()
    gitignore_findings = [f for f in findings if f.category == "gitignore"]
    assert gitignore_findings == []


@pytest.mark.skipif(not _IS_POSIX, reason="POSIX permission bits not supported on Windows")
def test_world_readable_permission_detected(tmp_path: Path) -> None:
    """Group/other read bits on a secret file must be flagged."""
    env = _write(tmp_path / ".env", mode=0o644)
    assert is_world_readable(env)

    findings = Scanner(tmp_path).scan()
    permission_findings = [f for f in findings if f.category == "permissions"]
    assert len(permission_findings) == 1
    assert permission_findings[0].severity == "warning"


@pytest.mark.skipif(not _IS_POSIX, reason="POSIX permission bits not supported on Windows")
def test_restricted_permission_not_flagged(tmp_path: Path) -> None:
    """Owner-only readable secret should NOT be flagged for permissions."""
    env = _write(tmp_path / ".env", mode=0o600)
    assert not is_world_readable(env)

    findings = Scanner(tmp_path).scan()
    assert not any(f.category == "permissions" for f in findings)


def test_scan_skips_node_modules(tmp_path: Path) -> None:
    """Secrets under node_modules are ignored by the scanner."""
    secret = _write(tmp_path / "node_modules" / "pkg" / ".env")
    findings = Scanner(tmp_path).scan()
    assert not any(f.path == str(secret) for f in findings)


@pytest.mark.skipif(not _IS_POSIX, reason="POSIX permission bits not supported on Windows")
def test_ssh_dir_audit_flags_world_readable_key(tmp_path: Path) -> None:
    """A world-readable private key in ~/.ssh must be flagged as critical."""
    key = _write(tmp_path / "id_rsa", mode=0o644)
    findings = Scanner(tmp_path).scan_ssh_dir(tmp_path)
    assert any(f.path == str(key) and f.severity == "critical" for f in findings)


def test_is_gitignored_supports_glob_rules(tmp_path: Path) -> None:
    """Glob-style gitignore rules (*.env, .env.*) should be honoured."""
    env1 = _write(tmp_path / "a.env")
    _write(tmp_path / ".gitignore", content="*.env\n")
    assert is_gitignored(env1)

    env2 = _write(tmp_path / "b" / ".env.local")
    _write(tmp_path / ".gitignore", content=".env.*\n")
    assert is_gitignored(env2)
