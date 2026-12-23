"""Platform backend selector."""

from __future__ import annotations

import sys

from lid_hook.backends.base import PlatformBackend


def get_backend(platform_name: str | None = None) -> PlatformBackend:
    """Return the active platform backend for Linux or macOS."""
    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        from lid_hook.backends.systemd import SystemdBackend

        return SystemdBackend()
    if plat == "darwin":
        from lid_hook.backends.macos import MacOSBackend

        return MacOSBackend()
    raise RuntimeError(
        f"Unsupported platform {plat!r}. lid-hook v0.1.0 supports Linux (systemd-logind) "
        "and macOS (IOKit)."
    )
