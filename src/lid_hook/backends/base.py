"""Abstract backend protocol shared by Linux and macOS implementations."""

from __future__ import annotations

import asyncio
from typing import Protocol

from lid_hook.events import DoctorCheck, PlatformSnapshot


class PlatformBackend(Protocol):
    name: str

    async def probe(self) -> PlatformSnapshot:
        """Read current lid, display, power, and network state."""

    async def doctor(self) -> list[DoctorCheck]:
        """Run platform-specific health and permission diagnostics."""

    def max_safe_timeout_sec(self, configured: float) -> float:
        """Clamp configured hook budget safely inside OS inhibitor limits."""

    def network_online(self) -> bool | None:
        """Fast synchronous check returning True when a default route is up."""

    async def run(self, engine: object, stop_event: asyncio.Event) -> None:
        """Run the background event listener until stop_event is set."""
