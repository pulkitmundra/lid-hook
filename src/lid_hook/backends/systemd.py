"""Linux systemd-logind D-Bus backend using pure-Python dbus-fast."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable
from typing import Any

from lid_hook.backends.probes import linux_network_online, linux_probe
from lid_hook.engine import LidHookEngine
from lid_hook.events import DoctorCheck, LifecycleEvent, PlatformSnapshot, Trigger

log = logging.getLogger("lid_hook.systemd")

LOGIND_DEST = "org.freedesktop.login1"
LOGIND_PATH = "/org/freedesktop/login1"
LOGIND_IFACE = "org.freedesktop.login1.Manager"
PROPS_IFACE = "org.freedesktop.DBus.Properties"


def _close_fd_safely(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def compute_safe_linux_budget(configured: float, inhibit_delay_usec: int | None) -> float:
    """Clamp hook budget safely below systemd-logind's InhibitDelayMaxUSec."""
    if not inhibit_delay_usec or inhibit_delay_usec <= 0:
        return configured
    delay_sec = inhibit_delay_usec / 1_000_000.0
    safe_cap = max(1.0, delay_sec - 2.0)
    return min(configured, safe_cap)


class LogindInhibitorStateMachine:
    """Race-safe inhibitor FD ownership matching handle-lid-switch + sleep semantics."""

    def __init__(
        self,
        manager: Any,
        engine: LidHookEngine,
        *,
        uses_lid_events: bool,
        uses_sleep_events: bool,
        probe_fn: Callable[[bool | None], PlatformSnapshot] = linux_probe,
        close_fd: Callable[[int], None] = _close_fd_safely,
        delay_usec: int | None = None,
    ) -> None:
        self.manager = manager
        self.engine = engine
        self.uses_lid_events = uses_lid_events
        self.uses_sleep_events = uses_sleep_events
        self.probe_fn = probe_fn
        self.close_fd = close_fd
        self.delay_usec = delay_usec

        self.lid_fd: int = -1
        self.sleep_fd: int = -1
        self.lid_closed: bool = False
        self._lid_pending = False
        self._sleep_pending = False
        self._closed = False
        self._lid_task: asyncio.Task[None] | None = None
        self._sleep_task: asyncio.Task[None] | None = None

    def release_lid_fd(self) -> None:
        fd = self.lid_fd
        self.lid_fd = -1
        if fd >= 0:
            self.close_fd(fd)

    def release_sleep_fd(self) -> None:
        fd = self.sleep_fd
        self.sleep_fd = -1
        if fd >= 0:
            self.close_fd(fd)

    def release_all(self) -> None:
        self._closed = True
        self.release_lid_fd()
        self.release_sleep_fd()

    async def acquire_lid_if_needed(self) -> None:
        if (
            self._closed
            or not self.uses_lid_events
            or self.lid_closed
            or self.lid_fd >= 0
            or self._lid_pending
        ):
            return
        self._lid_pending = True
        try:
            raw_fd = await self.manager.call_inhibit(
                "handle-lid-switch",
                "lid-hook",
                "Run user lid_close hooks before suspend",
                "block",
            )
            fd = int(raw_fd)
        except Exception as exc:
            self._lid_pending = False
            log.warning("Failed to acquire handle-lid-switch inhibitor: %s", exc)
            return

        self._lid_pending = False
        if self._closed or self.lid_closed or self.lid_fd >= 0:
            # Close stale/late FD immediately so we never wedge lid suspend.
            self.close_fd(fd)
            return
        self.lid_fd = fd
        log.debug("Acquired handle-lid-switch block inhibitor (fd=%d)", fd)

    async def acquire_sleep_if_needed(self) -> None:
        if self._closed or not self.uses_sleep_events or self.sleep_fd >= 0 or self._sleep_pending:
            return
        self._sleep_pending = True
        try:
            raw_fd = await self.manager.call_inhibit(
                "sleep",
                "lid-hook",
                "Run user pre_sleep hooks before network teardown",
                "delay",
            )
            fd = int(raw_fd)
        except Exception as exc:
            self._sleep_pending = False
            log.warning("Failed to acquire sleep delay inhibitor: %s", exc)
            return

        self._sleep_pending = False
        if self._closed or self.sleep_fd >= 0:
            self.close_fd(fd)
            return
        self.sleep_fd = fd
        log.debug("Acquired sleep delay inhibitor (fd=%d)", fd)

    async def initialize(self, initial_lid_closed: bool) -> None:
        self.lid_closed = initial_lid_closed
        await self.acquire_lid_if_needed()
        await self.acquire_sleep_if_needed()

    def on_lid_closed_changed(self, is_closed: bool) -> None:
        if self._closed or self.lid_closed == is_closed:
            return
        self.lid_closed = is_closed
        if not is_closed:
            self.engine.abort_in_flight_lid_close()
            self._lid_task = asyncio.create_task(self._handle_lid_open())
            return
        self._lid_task = asyncio.create_task(self._handle_lid_close())

    def on_prepare_for_sleep(self, sleeping: bool) -> None:
        if self._closed:
            return
        self._sleep_task = asyncio.create_task(self._handle_prepare_for_sleep(sleeping))

    async def _handle_lid_open(self) -> None:
        await self.acquire_lid_if_needed()
        snap = self.probe_fn(False)
        event = LifecycleEvent(trigger=Trigger.LID_OPEN, source="systemd-logind", snapshot=snap)
        await self.engine.handle_event(event)

    async def _handle_lid_close(self) -> None:
        budget = compute_safe_linux_budget(self.engine.max_budget_sec, self.delay_usec)
        snap = self.probe_fn(True)
        event = LifecycleEvent(trigger=Trigger.LID_CLOSE, source="systemd-logind", snapshot=snap)
        try:
            await self.engine.handle_event(event, budget_override_sec=budget)
        finally:
            if self.lid_closed or self._closed:
                # Releasing block FD while LidClosed=true lets logind apply HandleLidSwitch.
                self.release_lid_fd()
            else:
                await self.acquire_lid_if_needed()

    async def _handle_prepare_for_sleep(self, sleeping: bool) -> None:
        if sleeping:
            budget = compute_safe_linux_budget(self.engine.max_budget_sec, self.delay_usec)
            snap = self.probe_fn(self.lid_closed)
            event = LifecycleEvent(
                trigger=Trigger.PRE_SLEEP,
                source="systemd-logind",
                snapshot=snap,
            )
            try:
                await self.engine.handle_event(event, budget_override_sec=budget)
            finally:
                self.release_sleep_fd()
        else:
            await self.acquire_sleep_if_needed()
            await self.acquire_lid_if_needed()
            snap = self.probe_fn(self.lid_closed)
            event = LifecycleEvent(
                trigger=Trigger.POST_WAKE,
                source="systemd-logind",
                snapshot=snap,
            )
            await self.engine.handle_event(event)

    async def wait_pending_tasks(self) -> None:
        tasks = [t for t in (self._lid_task, self._sleep_task) if t is not None and not t.done()]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)


class SystemdBackend:
    """Linux backend powered by org.freedesktop.login1 over dbus-fast."""

    name = "linux-systemd-logind"

    def max_safe_timeout_sec(self, configured: float) -> float:
        return configured

    def network_online(self) -> bool | None:
        return linux_network_online()

    async def _connect(self) -> tuple[Any, Any, Any]:
        from dbus_fast import BusType
        from dbus_fast.aio import MessageBus

        bus = await MessageBus(bus_type=BusType.SYSTEM, negotiate_unix_fd=True).connect()
        intro = await bus.introspect(LOGIND_DEST, LOGIND_PATH)
        proxy = bus.get_proxy_object(LOGIND_DEST, LOGIND_PATH, intro)
        manager = proxy.get_interface(LOGIND_IFACE)
        props = proxy.get_interface(PROPS_IFACE)
        return bus, manager, props

    async def probe(self) -> PlatformSnapshot:
        lid_closed: bool | None = None
        bus = None
        try:
            bus, manager, _ = await self._connect()
            lid_closed = bool(await manager.get_lid_closed())
        except Exception:
            lid_closed = None
        finally:
            if bus is not None:
                bus.disconnect()
        return linux_probe(lid_closed=lid_closed)

    async def doctor(self) -> list[DoctorCheck]:
        checks: list[DoctorCheck] = []
        bus = None
        try:
            bus, manager, _ = await self._connect()
            checks.append(DoctorCheck("systemd-logind D-Bus", True, "connected (unix FD enabled)"))
            lid_closed = bool(await manager.get_lid_closed())
            checks.append(DoctorCheck("LidClosed property", True, str(lid_closed)))
            delay_usec = int(await manager.get_inhibit_delay_max_u_sec())
            delay_sec = delay_usec / 1_000_000.0
            checks.append(
                DoctorCheck(
                    "InhibitDelayMaxSec",
                    True,
                    f"{delay_sec:.1f}s",
                    warning=delay_sec < 10.0,
                )
            )
            inhibitors = await manager.call_list_inhibitors()
            lid_blockers = [
                f"{item[1]} ({item[3]})"
                for item in inhibitors
                if "handle-lid-switch" in str(item[0]) and str(item[3]) == "block"
            ]
            checks.append(
                DoctorCheck(
                    "Competing lid blockers",
                    True,
                    ", ".join(lid_blockers) if lid_blockers else "none",
                    warning=bool(lid_blockers),
                )
            )
        except Exception as exc:
            checks.append(DoctorCheck("systemd-logind D-Bus", False, str(exc)))
        finally:
            if bus is not None:
                bus.disconnect()

        snap = linux_probe()
        checks.append(
            DoctorCheck(
                "External display probe",
                snap.external_display_connected is not None,
                str(snap.external_display_connected),
                warning=snap.external_display_connected is None,
            )
        )
        checks.append(
            DoctorCheck(
                "AC power probe",
                snap.on_ac_power is not None,
                str(snap.on_ac_power),
                warning=snap.on_ac_power is None,
            )
        )
        checks.append(
            DoctorCheck(
                "Network online probe",
                snap.network_online is not None,
                str(snap.network_online),
                warning=snap.network_online is None,
            )
        )
        return checks

    async def run(self, engine: LidHookEngine, stop_event: asyncio.Event) -> None:
        bus, manager, props = await self._connect()
        try:
            delay_usec = int(await manager.get_inhibit_delay_max_u_sec())
            initial_lid = bool(await manager.get_lid_closed())
            sm = LogindInhibitorStateMachine(
                manager,
                engine,
                uses_lid_events=engine.config.uses_lid_events,
                uses_sleep_events=engine.config.uses_sleep_events,
                delay_usec=delay_usec,
            )

            def _on_props_changed(
                iface: str, changed: dict[str, Any], _invalidated: list[str]
            ) -> None:
                if iface == LOGIND_IFACE and "LidClosed" in changed:
                    val = changed["LidClosed"]
                    raw = val.value if hasattr(val, "value") else val
                    sm.on_lid_closed_changed(bool(raw))

            def _on_prepare_for_sleep(sleeping: bool) -> None:
                sm.on_prepare_for_sleep(bool(sleeping))

            props.on_properties_changed(_on_props_changed)
            manager.on_prepare_for_sleep(_on_prepare_for_sleep)
            await sm.initialize(initial_lid)
            log.info(
                "lid-hook listening on systemd-logind (lid_inhibit=%s, sleep_inhibit=%s, "
                "delay_max=%.1fs)",
                sm.lid_fd >= 0,
                sm.sleep_fd >= 0,
                delay_usec / 1_000_000.0,
            )
            await stop_event.wait()
            await sm.wait_pending_tasks()
            sm.release_all()
        finally:
            bus.disconnect()
