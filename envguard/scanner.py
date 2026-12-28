"""Static security audit: exposed ``.env`` files, insecure permissions, gitignore checks.

This module performs a one-shot, non-realtime scan of a target directory. It is
intentionally independent of the watcher so it can be unit-tested purely with
the filesystem (no ``psutil``/``watchdog`` involved).
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Finding:
    """A single security finding produced by a scan."""

    path: str
    category: str
    severity: str
    message: str


SECRET_GLOBS = [".env", ".env.*", ".env.local", ".env.production", ".env.development"]


def is_world_readable(path: str | os.PathLike[str]) -> bool:
    """Return ``True`` if *path* is readable by group/other users.

    On POSIX systems (Linux/macOS) this checks the permission bits directly:
    any group-read or other-read bit (``0o044``) on a secret file is a risk.

    On Windows the POSIX permission bits reported by ``os.stat`` are not
    meaningful - Windows uses ACLs, and ``os.chmod`` only honors the
    read-only attribute. True ACL inspection needs the ``pywin32`` dependency,
    which we deliberately avoid to keep EnvGuard lightweight. So on Windows
    this returns ``False``: the classic "world-readable secret" problem is a
    POSIX concern, and default Windows user files are not world-readable.
    """
    if os.name == "nt":
        # Windows: POSIX bits are unreliable; ACL inspection is out of scope.
        return False
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return bool(mode & 0o044)


def _read_gitignore(directory: Path) -> str:
    """Return the contents of *directory*/.gitignore, or an empty string."""
    gi = directory / ".gitignore"
    try:
        return gi.read_text(encoding="utf-8")
    except OSError:
        return ""


def is_gitignored(target: str | os.PathLike[str]) -> bool:
    """Return ``True`` if *target* is covered by a ``.gitignore``."""
    target_path = Path(target).resolve()
    directory = target_path.parent
    basename = target_path.name

    seen: set[Path] = set()
    while True:
        if directory in seen or directory == directory.parent:
            return False
        seen.add(directory)
        text = _read_gitignore(directory)
        if text:
            for raw in text.splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "/" in line:
                    rel = os.path.relpath(target_path, directory).replace("\\", "/")
                    if fnmatch.fnmatch(rel, line) or fnmatch.fnmatch(rel, line.rstrip("/")):
                        return True
                else:
                    if fnmatch.fnmatch(basename, line):
                        return True
        directory = directory.parent


class Scanner:
    """Performs a one-time audit of a target directory tree."""

    def __init__(self, target: str | os.PathLike[str]) -> None:
        self.target = Path(target).expanduser()

    def _iter_secret_files(self) -> list[Path]:
        """Return secret-bearing files under the target directory."""
        matches: list[Path] = []
        if not self.target.exists():
            return matches
        if self.target.is_file():
            if self._is_secret_name(self.target.name):
                matches.append(self.target)
            return matches
        for root, dirs, files in os.walk(self.target):
            dirs[:] = [d for d in dirs if d not in {"node_modules", ".git", ".venv", "venv", "__pycache__"}]
            for name in files:
                if self._is_secret_name(name):
                    matches.append(Path(root) / name)
        return matches

    @staticmethod
    def _is_secret_name(name: str) -> bool:
        return any(fnmatch.fnmatch(name, pat) for pat in SECRET_GLOBS)

    def scan(self) -> list[Finding]:
        """Run the audit and return a list of findings (possibly empty)."""
        findings: list[Finding] = []
        for secret_file in self._iter_secret_files():
            rel = os.path.relpath(secret_file, self.target)
            if is_world_readable(secret_file):
                findings.append(Finding(
                    path=str(secret_file),
                    category="permissions",
                    severity="warning",
                    message=f"Secret file has group/other read permissions: {rel}",
                ))
            if not is_gitignored(secret_file):
                findings.append(Finding(
                    path=str(secret_file),
                    category="gitignore",
                    severity="critical",
                    message=f"Secret file is NOT listed in a .gitignore: {rel}",
                ))
        return findings

    def scan_ssh_dir(self, ssh_dir: str | os.PathLike[str] = "~/.ssh") -> list[Finding]:
        """Audit an SSH directory for world-readable private keys."""
        findings: list[Finding] = []
        ssh = Path(ssh_dir).expanduser()
        if not ssh.is_dir():
            return findings
        for entry in ssh.iterdir():
            if not entry.is_file():
                continue
            name = entry.name
            if name.startswith("id_") and ".pub" not in name and not name.startswith("authorized"):
                if is_world_readable(entry):
                    findings.append(Finding(
                        path=str(entry),
                        category="ssh-permissions",
                        severity="critical",
                        message=f"Private SSH key is world/group readable: {name}",
                    ))
        return findings
