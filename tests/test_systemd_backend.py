import asyncio
import sys

from lid_hook.backends.systemd import LogindInhibitorStateMachine, compute_safe_linux_budget
from lid_hook.config import AppConfig, GeneralConfig, HookConfig
from lid_hook.engine import LidHookEngine
from lid_hook.events import PlatformSnapshot, Trigger


class FakeLogindManager:
    def __init__(self) -> None:
        self.next_fd = 10
        self.calls: list[tuple[str, str, str, str]] = []
        self.gate: asyncio.Event | None = None

    async def call_inhibit(self, what: str, who: str, why: str, mode: str) -> int:
        self.calls.append((what, who, why, mode))
        if self.gate is not None:
            await self.gate.wait()
        fd = self.next_fd
        self.next_fd += 1
        return fd


def test_compute_safe_linux_budget() -> None:
    assert compute_safe_linux_budget(20.0, 5_000_000) == 3.0
    assert compute_safe_linux_budget(20.0, 30_000_000) == 20.0
    assert compute_safe_linux_budget(20.0, 1_000_000) == 1.0


async def test_lid_close_and_prepare_for_sleep_release_fds() -> None:
    closed: list[int] = []
    mgr = FakeLogindManager()
    cfg = AppConfig(
        general=GeneralConfig(max_total_timeout_sec=5.0, dedupe_window_sec=10.0),
        hooks=(
            HookConfig(
                name="h",
                on=(Trigger.LID_CLOSE, Trigger.PRE_SLEEP, Trigger.POST_WAKE),
                command=(sys.executable, "-c", "pass"),
            ),
        ),
    )
    engine = LidHookEngine(cfg)
    sm = LogindInhibitorStateMachine(
        mgr,
        engine,
        uses_lid_events=True,
        uses_sleep_events=True,
        probe_fn=lambda lid: PlatformSnapshot(lid_closed=lid, external_display_connected=False),
        close_fd=closed.append,
        delay_usec=30_000_000,
    )
    await sm.initialize(initial_lid_closed=False)
    assert sm.lid_fd == 10
    assert sm.sleep_fd == 11

    sm.on_lid_closed_changed(True)
    await sm.wait_pending_tasks()
    assert sm.lid_fd == -1
    assert 10 in closed

    sm.on_prepare_for_sleep(True)
    await sm.wait_pending_tasks()
    assert sm.sleep_fd == -1
    assert 11 in closed

    sm.on_prepare_for_sleep(False)
    await sm.wait_pending_tasks()
    assert sm.sleep_fd == 12
    sm.release_all()
    assert 12 in closed


async def test_late_fd_closed_immediately_if_lid_already_closed() -> None:
    closed: list[int] = []
    mgr = FakeLogindManager()
    mgr.gate = asyncio.Event()
    cfg = AppConfig(hooks=(HookConfig(name="h", on=(Trigger.LID_CLOSE,), command=("true",)),))
    sm = LogindInhibitorStateMachine(
        mgr,
        LidHookEngine(cfg),
        uses_lid_events=True,
        uses_sleep_events=False,
        probe_fn=lambda lid: PlatformSnapshot(lid_closed=lid),
        close_fd=closed.append,
    )
    acq_task = asyncio.create_task(sm.acquire_lid_if_needed())
    await asyncio.sleep(0.02)
    sm.lid_closed = True
    mgr.gate.set()
    await acq_task
    assert sm.lid_fd == -1
    assert closed == [10]
