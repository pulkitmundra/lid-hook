import asyncio
import sys
import threading

from lid_hook.backends.macos import (
    K_IO_MESSAGE_CAN_SYSTEM_SLEEP,
    K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON,
    K_IO_MESSAGE_SYSTEM_WILL_SLEEP,
    MacOSBackend,
    MacPowerDispatcher,
)
from lid_hook.config import AppConfig, GeneralConfig, HookConfig
from lid_hook.engine import LidHookEngine
from lid_hook.events import PlatformSnapshot, Trigger


def test_macos_timeout_cap() -> None:
    backend = MacOSBackend()
    assert backend.max_safe_timeout_sec(60.0) == 25.0
    assert backend.max_safe_timeout_sec(10.0) == 10.0


async def test_macos_dispatcher_allows_can_sleep_and_will_sleep() -> None:
    loop = asyncio.get_running_loop()
    allowed: list[int] = []
    cfg = AppConfig(
        general=GeneralConfig(max_total_timeout_sec=5.0),
        hooks=(
            HookConfig(
                name="h",
                on=(Trigger.LID_CLOSE, Trigger.POST_WAKE),
                command=(sys.executable, "-c", "pass"),
            ),
        ),
    )
    state = {"lid": True}
    dispatcher = MacPowerDispatcher(
        loop,
        LidHookEngine(cfg),
        allowed.append,
        probe_fn=lambda: PlatformSnapshot(lid_closed=state["lid"]),
        max_timeout_sec=5.0,
    )

    # Idle sleep check must be acknowledged immediately
    dispatcher.handle_message(K_IO_MESSAGE_CAN_SYSTEM_SLEEP, 111)
    assert allowed == [111]

    # Run WillSleep on a separate thread like CFRunLoop does
    t = threading.Thread(
        target=dispatcher.handle_message,
        args=(K_IO_MESSAGE_SYSTEM_WILL_SLEEP, 222),
    )
    t.start()
    while t.is_alive():
        await asyncio.sleep(0.02)
    t.join()
    assert allowed == [111, 222]

    state["lid"] = False
    dispatcher.handle_message(K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON, 333)
    await asyncio.sleep(0.1)
    assert allowed == [111, 222]
