"""Normalized lifecycle event and platform probe data models."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum


class Trigger(str, Enum):
    LID_CLOSE = "lid_close"
    PRE_SLEEP = "pre_sleep"
    LID_OPEN = "lid_open"
    POST_WAKE = "post_wake"


class PowerMode(str, Enum):
    ANY = "any"
    AC = "ac"
    BATTERY = "battery"


@dataclass(frozen=True)
class PlatformSnapshot:
    lid_closed: bool | None = None
    external_display_connected: bool | None = None
    on_ac_power: bool | None = None
    network_online: bool | None = None


@dataclass(frozen=True)
class LifecycleEvent:
    trigger: Trigger
    source: str
    snapshot: PlatformSnapshot = field(default_factory=PlatformSnapshot)
    timestamp: float = field(default_factory=time.monotonic)


@dataclass(frozen=True)
class DoctorCheck:
    name: str
    ok: bool
    detail: str
    warning: bool = False
