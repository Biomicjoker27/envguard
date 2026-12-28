"""EnvGuard - monitor sensitive local files for unauthorized access.

EnvGuard is a cross-platform CLI security tool that watches sensitive files
such as ``.env`` files, SSH keys, cloud credentials, and browser profile
directories for unauthorized access or modification, and raises instant
desktop and terminal alerts when a suspect (non-allowlisted) process is
detected touching them.
"""

from __future__ import annotations

__version__ = "0.1.0"
__app_name__ = "EnvGuard"

__all__ = ["__version__", "__app_name__"]
