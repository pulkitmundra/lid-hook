import asyncio
import sys

from lid_hook.config import AppConfig, GeneralConfig, HookConfig
from lid_hook.engine import LidHookEngine
from lid_hook.events import LifecycleEvent, PlatformSnapshot, Trigger


async def test_deduplicates_lid_close_and_pre_sleep() -> None:
    cfg = AppConfig(
        general=GeneralConfig(dedupe_window_sec=10.0, max_total_timeout_sec=5.0),
        hooks=(
            HookConfig(
                name="both",
                on=(Trigger.LID_CLOSE, Trigger.PRE_SLEEP),
                command=(sys.executable, "-c", "pass"),
            ),
        ),
    )
    engine = LidHookEngine(cfg)
    snap = PlatformSnapshot(lid_closed=True)
    r1 = await engine.handle_event(LifecycleEvent(Trigger.LID_CLOSE, "t", snap, timestamp=100.0))
    assert r1[0].status == "ok"

    r2 = await engine.handle_event(LifecycleEvent(Trigger.PRE_SLEEP, "t", snap, timestamp=100.5))
    assert r2[0].status == "skipped"
    assert r2[0].detail == "deduplicated"

    r3 = await engine.handle_event(LifecycleEvent(Trigger.PRE_SLEEP, "t", snap, timestamp=112.0))
    assert r3[0].status == "ok"


async def test_lid_open_aborts_in_flight_lid_close() -> None:
    cfg = AppConfig(
        general=GeneralConfig(dedupe_window_sec=10.0, max_total_timeout_sec=5.0),
        hooks=(
            HookConfig(
                name="slow",
                on=(Trigger.LID_CLOSE,),
                command=(sys.executable, "-c", "import time; time.sleep(5)"),
                timeout_sec=5.0,
            ),
        ),
    )
    engine = LidHookEngine(cfg)
    task = asyncio.create_task(
        engine.handle_event(LifecycleEvent(Trigger.LID_CLOSE, "t", PlatformSnapshot(True)))
    )
    await asyncio.sleep(0.1)
    assert engine.abort_in_flight_lid_close() is True
    results = await task
    assert results[0].status == "aborted"


async def test_post_wake_waits_for_network_reconnect() -> None:
    calls = {"n": 0}

    def _net_check() -> bool:
        calls["n"] += 1
        return calls["n"] >= 3

    cfg = AppConfig(
        general=GeneralConfig(max_total_timeout_sec=1.0),
        hooks=(
            HookConfig(
                name="wake-wh",
                on=(Trigger.POST_WAKE,),
                require_network=True,
                wait_for_network_sec=2.0,
                timeout_sec=2.0,
                command=(
                    sys.executable,
                    "-c",
                    "import os; assert os.environ['LID_HOOK_NETWORK_ONLINE']=='true'",
                ),
            ),
        ),
    )
    engine = LidHookEngine(
        cfg,
        network_check_fn=_net_check,
        network_poll_interval_sec=0.02,
    )
    res = await engine.handle_event(
        LifecycleEvent(Trigger.POST_WAKE, "t", PlatformSnapshot(network_online=False))
    )
    assert res[0].status == "ok"
    assert calls["n"] == 3


async def test_post_wake_network_wait_timeout_skips() -> None:
    cfg = AppConfig(
        general=GeneralConfig(max_total_timeout_sec=1.0),
        hooks=(
            HookConfig(
                name="wake-wh",
                on=(Trigger.POST_WAKE,),
                require_network=True,
                wait_for_network_sec=0.08,
                timeout_sec=1.0,
                command=(sys.executable, "-c", "pass"),
            ),
        ),
    )
    engine = LidHookEngine(
        cfg,
        network_check_fn=lambda: False,
        network_poll_interval_sec=0.02,
    )
    res = await engine.handle_event(
        LifecycleEvent(Trigger.POST_WAKE, "t", PlatformSnapshot(network_online=False))
    )
    assert res[0].status == "skipped"
    assert res[0].detail == "network_offline"
