"""Event coordination engine with deduplication, abort-on-reopen, and global budget."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import replace

from lid_hook.config import AppConfig
from lid_hook.events import LifecycleEvent, Trigger
from lid_hook.guards import evaluate_guards
from lid_hook.runner import HookResult, execute_hook

log = logging.getLogger("lid_hook.engine")

_PRE_SLEEP_PAIR = frozenset({Trigger.LID_CLOSE, Trigger.PRE_SLEEP})
_WAKE_TRIGGERS = frozenset({Trigger.LID_OPEN, Trigger.POST_WAKE})


class LidHookEngine:
    """Runs matching hooks while protecting OS inhibitor deadlines."""

    def __init__(
        self,
        config: AppConfig,
        *,
        max_budget_sec: float | None = None,
        network_check_fn: Callable[[], bool | None] | None = None,
        network_poll_interval_sec: float = 0.25,
    ) -> None:
        self.config = config
        self.max_budget_sec = (
            config.general.max_total_timeout_sec if max_budget_sec is None else max_budget_sec
        )
        self.network_check_fn = network_check_fn
        self.network_poll_interval_sec = max(0.01, network_poll_interval_sec)
        self._last_pre_sleep_run: dict[str, float] = {}
        self._active_lid_abort: asyncio.Event | None = None
        self._lock = asyncio.Lock()

    def abort_in_flight_lid_close(self) -> bool:
        """Signal any in-flight lid_close run to abort (e.g. user reopened lid)."""
        ev = self._active_lid_abort
        if ev is not None and not ev.is_set():
            log.info("Lid reopened mid-hook; aborting remaining lid_close actions")
            ev.set()
            return True
        return False

    async def _wait_for_network(
        self,
        wait_sec: float,
        abort_event: asyncio.Event | None,
    ) -> bool | None:
        if self.network_check_fn is None or wait_sec <= 0:
            return None
        deadline = time.monotonic() + wait_sec
        while True:
            if abort_event is not None and abort_event.is_set():
                return False
            online = await asyncio.to_thread(self.network_check_fn)
            if online is True:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return online
            sleep_for = min(self.network_poll_interval_sec, remaining)
            if abort_event is not None:
                try:
                    await asyncio.wait_for(abort_event.wait(), timeout=sleep_for)
                    return False
                except asyncio.TimeoutError:
                    pass
            else:
                await asyncio.sleep(sleep_for)

    async def handle_event(
        self,
        event: LifecycleEvent,
        *,
        dry_run: bool = False,
        only_hook: str | None = None,
        budget_override_sec: float | None = None,
        bypass_dedupe: bool = False,
    ) -> list[HookResult]:
        if event.trigger is Trigger.LID_OPEN:
            self.abort_in_flight_lid_close()

        budget = self.max_budget_sec if budget_override_sec is None else budget_override_sec
        if event.trigger in _WAKE_TRIGGERS and budget_override_sec is None:
            # Wake events do not hold a sleep inhibitor, so allow configured network waits.
            extra = sum(
                h.wait_for_network_sec + h.timeout_sec
                for h in self.config.hooks
                if event.trigger in h.on and (only_hook is None or h.name == only_hook)
            )
            budget = max(budget, extra)
        deadline = time.monotonic() + max(0.1, budget)
        abort_event = asyncio.Event() if event.trigger is Trigger.LID_CLOSE else None

        async with self._lock:
            if abort_event is not None:
                self._active_lid_abort = abort_event
            try:
                return await self._dispatch(
                    event,
                    deadline=deadline,
                    dry_run=dry_run,
                    only_hook=only_hook,
                    abort_event=abort_event,
                    bypass_dedupe=bypass_dedupe,
                )
            finally:
                if abort_event is not None and self._active_lid_abort is abort_event:
                    self._active_lid_abort = None

    async def _dispatch(
        self,
        event: LifecycleEvent,
        *,
        deadline: float,
        dry_run: bool,
        only_hook: str | None,
        abort_event: asyncio.Event | None,
        bypass_dedupe: bool,
    ) -> list[HookResult]:
        results: list[HookResult] = []
        now = event.timestamp
        dedupe_window = self.config.general.dedupe_window_sec
        current_event = event

        for hook in self.config.hooks:
            if only_hook is not None and hook.name != only_hook:
                continue

            if current_event.trigger not in hook.on:
                continue

            if (
                not bypass_dedupe
                and not dry_run
                and current_event.trigger in _PRE_SLEEP_PAIR
                and dedupe_window > 0
            ):
                last = self._last_pre_sleep_run.get(hook.name)
                if last is not None and (now - last) < dedupe_window:
                    log.info(
                        "Deduplicating hook %r on %s (ran %.2fs ago)",
                        hook.name,
                        current_event.trigger.value,
                        now - last,
                    )
                    results.append(HookResult(hook.name, "skipped", 0.0, "deduplicated"))
                    continue

            effective_event = current_event
            if (
                not dry_run
                and hook.wait_for_network_sec > 0
                and current_event.snapshot.network_online is False
                and self.network_check_fn is not None
            ):
                remaining_for_wait = max(0.0, deadline - time.monotonic() - 0.1)
                wait_cap = min(hook.wait_for_network_sec, remaining_for_wait)
                if wait_cap > 0:
                    log.info(
                        "Waiting up to %.1fs for network before hook %r on %s",
                        wait_cap,
                        hook.name,
                        current_event.trigger.value,
                    )
                    online = await self._wait_for_network(wait_cap, abort_event)
                    if online is True:
                        new_snap = replace(current_event.snapshot, network_online=True)
                        effective_event = replace(current_event, snapshot=new_snap)
                        current_event = effective_event

            should_run, reason = evaluate_guards(hook, effective_event)
            if not should_run:
                log.info(
                    "Skipping hook %r on %s (%s)",
                    hook.name,
                    effective_event.trigger.value,
                    reason,
                )
                results.append(HookResult(hook.name, "skipped", 0.0, reason))
                continue

            if abort_event is not None and abort_event.is_set():
                results.append(HookResult(hook.name, "aborted", 0.0, "lid_reopened"))
                continue

            remaining = deadline - time.monotonic()
            if not dry_run and remaining <= 0.1:
                results.append(HookResult(hook.name, "timeout", 0.0, "global budget exhausted"))
                continue

            per_hook_timeout = hook.timeout_sec if dry_run else min(hook.timeout_sec, remaining)
            res = await execute_hook(
                hook,
                effective_event,
                timeout=per_hook_timeout,
                dry_run=dry_run,
                abort_event=abort_event,
            )
            results.append(res)
            log.info(
                "Hook %r on %s -> %s (%.0fms) %s",
                res.name,
                effective_event.trigger.value,
                res.status,
                res.duration_ms,
                res.detail,
            )

            if (
                not dry_run
                and effective_event.trigger in _PRE_SLEEP_PAIR
                and res.status
                in (
                    "ok",
                    "failed",
                    "timeout",
                )
            ):
                self._last_pre_sleep_run[hook.name] = now

        return results
