"""macOS IOKit backend via stdlib ctypes (zero PyObjC or Swift compiler required)."""

from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import logging
import threading
from collections.abc import Callable
from typing import Any

from lid_hook.backends.probes import macos_network_online, macos_probe
from lid_hook.engine import LidHookEngine
from lid_hook.events import DoctorCheck, LifecycleEvent, PlatformSnapshot, Trigger

log = logging.getLogger("lid_hook.macos")

# IOKit power management message constants (IOPMLib.h / IOMessage.h)
K_IO_MESSAGE_CAN_SYSTEM_SLEEP = 0xE0000270
K_IO_MESSAGE_SYSTEM_WILL_SLEEP = 0xE0000280
K_IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP = 0xE0000290
K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON = 0xE0000300

# macOS kernel forces sleep after ~30s regardless of acknowledgement.
MACOS_SAFE_TIMEOUT_CAP_SEC = 25.0


class MacPowerDispatcher:
    """Testable dispatcher converting IOKit power messages into LifecycleEvents."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        engine: LidHookEngine,
        allow_power_change: Callable[[int], None],
        *,
        probe_fn: Callable[[], PlatformSnapshot] = macos_probe,
        max_timeout_sec: float = MACOS_SAFE_TIMEOUT_CAP_SEC,
    ) -> None:
        self.loop = loop
        self.engine = engine
        self.allow_power_change = allow_power_change
        self.probe_fn = probe_fn
        self.max_timeout_sec = min(max_timeout_sec, MACOS_SAFE_TIMEOUT_CAP_SEC)
        self._was_lid_closed_at_sleep = False

    def handle_message(self, message_type: int, notification_id: int) -> None:
        """Called synchronously on the CFRunLoop thread by IOKit."""
        if message_type == K_IO_MESSAGE_CAN_SYSTEM_SLEEP:
            # Always acknowledge idle sleep checks immediately so we never stall idle sleep.
            self.allow_power_change(notification_id)
            return

        if message_type == K_IO_MESSAGE_SYSTEM_WILL_SLEEP:
            budget = min(self.engine.max_budget_sec, self.max_timeout_sec)
            done = threading.Event()

            async def _run_pre_sleep() -> None:
                try:
                    snap = self.probe_fn()
                    lid_closed = bool(snap.lid_closed)
                    self._was_lid_closed_at_sleep = lid_closed
                    trigger = Trigger.LID_CLOSE if lid_closed else Trigger.PRE_SLEEP
                    event = LifecycleEvent(trigger=trigger, source="macos-iokit", snapshot=snap)
                    await self.engine.handle_event(event, budget_override_sec=budget)
                except Exception:
                    log.exception("Error during macOS pre-sleep hook execution")
                finally:
                    done.set()

            try:
                self.loop.call_soon_threadsafe(
                    lambda: asyncio.ensure_future(_run_pre_sleep(), loop=self.loop)
                )
                done.wait(timeout=budget + 0.5)
            finally:
                self.allow_power_change(notification_id)
            return

        if message_type == K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON:
            was_closed = self._was_lid_closed_at_sleep
            self._was_lid_closed_at_sleep = False

            async def _run_post_wake() -> None:
                snap = self.probe_fn()
                if was_closed and snap.lid_closed is False:
                    await self.engine.handle_event(
                        LifecycleEvent(Trigger.LID_OPEN, "macos-iokit", snap)
                    )
                await self.engine.handle_event(
                    LifecycleEvent(Trigger.POST_WAKE, "macos-iokit", snap)
                )

            self.loop.call_soon_threadsafe(
                lambda: asyncio.ensure_future(_run_post_wake(), loop=self.loop)
            )


class MacOSBackend:
    """macOS backend powered by IOKit IORegisterForSystemPower via ctypes."""

    name = "macos-iokit"

    def max_safe_timeout_sec(self, configured: float) -> float:
        return min(configured, MACOS_SAFE_TIMEOUT_CAP_SEC)

    def network_online(self) -> bool | None:
        return macos_network_online()

    async def probe(self) -> PlatformSnapshot:
        return await asyncio.to_thread(macos_probe)

    async def doctor(self) -> list[DoctorCheck]:
        checks: list[DoctorCheck] = []
        iokit_path = ctypes.util.find_library("IOKit")
        cf_path = ctypes.util.find_library("CoreFoundation")
        checks.append(DoctorCheck("IOKit framework", bool(iokit_path), iokit_path or "not found"))
        checks.append(
            DoctorCheck("CoreFoundation framework", bool(cf_path), cf_path or "not found")
        )
        snap = await self.probe()
        checks.append(
            DoctorCheck(
                "AppleClamshellState probe",
                snap.lid_closed is not None,
                str(snap.lid_closed),
                warning=snap.lid_closed is None,
            )
        )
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
        checks.append(
            DoctorCheck(
                "Kernel sleep timeout cap",
                True,
                f"{MACOS_SAFE_TIMEOUT_CAP_SEC:.1f}s (inside macOS 30s limit)",
            )
        )
        return checks

    async def run(self, engine: LidHookEngine, stop_event: asyncio.Event) -> None:
        iokit_path = ctypes.util.find_library("IOKit")
        cf_path = ctypes.util.find_library("CoreFoundation")
        if not iokit_path or not cf_path:
            raise RuntimeError("IOKit / CoreFoundation frameworks not available")

        iokit = ctypes.CDLL(iokit_path)
        cf = ctypes.CDLL(cf_path)

        io_connect_t = ctypes.c_uint32
        io_service_t = ctypes.c_uint32
        io_object_t = ctypes.c_uint32
        natural_t = ctypes.c_uint32
        kern_return_t = ctypes.c_int
        io_notification_port_ref = ctypes.c_void_p
        io_callback_t = ctypes.CFUNCTYPE(
            None, ctypes.c_void_p, io_service_t, natural_t, ctypes.c_void_p
        )

        iokit.IORegisterForSystemPower.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(io_notification_port_ref),
            io_callback_t,
            ctypes.POINTER(io_object_t),
        ]
        iokit.IORegisterForSystemPower.restype = io_connect_t
        # Signature: IOReturn IOAllowPowerChange(io_connect_t kernelPort, long notificationID)
        iokit.IOAllowPowerChange.argtypes = [io_connect_t, ctypes.c_long]
        iokit.IOAllowPowerChange.restype = kern_return_t
        iokit.IODeregisterForSystemPower.argtypes = [ctypes.POINTER(io_object_t)]
        iokit.IODeregisterForSystemPower.restype = kern_return_t
        iokit.IOServiceClose.argtypes = [io_connect_t]
        iokit.IOServiceClose.restype = kern_return_t
        iokit.IONotificationPortDestroy.argtypes = [io_notification_port_ref]
        iokit.IONotificationPortGetRunLoopSource.argtypes = [io_notification_port_ref]
        iokit.IONotificationPortGetRunLoopSource.restype = ctypes.c_void_p

        cf.CFRunLoopGetCurrent.restype = ctypes.c_void_p
        cf.CFRunLoopAddSource.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        cf.CFRunLoopRun.restype = None
        cf.CFRunLoopStop.argtypes = [ctypes.c_void_p]

        loop = asyncio.get_running_loop()
        runloop_holder: dict[str, Any] = {"rl": None, "err": None}
        ready = threading.Event()
        root_port = 0

        def _allow(notif_id: int) -> None:
            if root_port:
                iokit.IOAllowPowerChange(root_port, ctypes.c_long(notif_id))

        dispatcher = MacPowerDispatcher(loop, engine, _allow)

        def _raw_callback(
            _refcon: int | None,
            _service: int,
            message_type: int,
            message_argument: int | None,
        ) -> None:
            notif_id = int(message_argument or 0)
            dispatcher.handle_message(int(message_type), notif_id)

        c_callback = io_callback_t(_raw_callback)

        def _runloop_thread() -> None:
            nonlocal root_port
            notif_port = io_notification_port_ref()
            notifier_obj = io_object_t()
            port = int(
                iokit.IORegisterForSystemPower(
                    None,
                    ctypes.byref(notif_port),
                    c_callback,
                    ctypes.byref(notifier_obj),
                )
            )
            if not port:
                runloop_holder["err"] = RuntimeError("IORegisterForSystemPower returned 0")
                ready.set()
                return
            root_port = port
            rl_source = iokit.IONotificationPortGetRunLoopSource(notif_port)
            rl = cf.CFRunLoopGetCurrent()
            default_mode = ctypes.c_void_p.in_dll(cf, "kCFRunLoopDefaultMode")
            cf.CFRunLoopAddSource(rl, rl_source, default_mode)
            runloop_holder["rl"] = rl
            ready.set()
            try:
                cf.CFRunLoopRun()
            finally:
                iokit.IODeregisterForSystemPower(ctypes.byref(notifier_obj))
                iokit.IONotificationPortDestroy(notif_port)
                iokit.IOServiceClose(root_port)
                root_port = 0

        t = threading.Thread(target=_runloop_thread, name="lid-hook-iokit", daemon=True)
        t.start()
        ready.wait(timeout=5.0)
        if runloop_holder["err"] is not None:
            raise runloop_holder["err"]

        log.info(
            "lid-hook listening on macOS IOKit (timeout cap=%.1fs)", MACOS_SAFE_TIMEOUT_CAP_SEC
        )
        try:
            await stop_event.wait()
        finally:
            rl = runloop_holder["rl"]
            if rl is not None:
                cf.CFRunLoopStop(rl)
            t.join(timeout=2.0)
