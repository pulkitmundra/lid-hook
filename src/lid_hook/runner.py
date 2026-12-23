"""Async hook runner for argv commands, shell commands, and HTTP webhooks."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from lid_hook.config import HookConfig, expand_vars, redact_url
from lid_hook.events import LifecycleEvent

log = logging.getLogger("lid_hook.runner")


@dataclass(frozen=True)
class HookResult:
    name: str
    status: str  # ok | skipped | failed | aborted | timeout | dry_run
    duration_ms: float
    detail: str = ""


def _bool_str(val: bool | None) -> str:
    if val is None:
        return "unknown"
    return "true" if val else "false"


def build_hook_env(hook: HookConfig, event: LifecycleEvent) -> dict[str, str]:
    """Build subprocess/template environment variables for an event."""
    env = dict(os.environ)
    env.update(hook.env)
    snap = event.snapshot
    env.update(
        {
            "LID_HOOK_EVENT": event.trigger.value,
            "LID_HOOK_SOURCE": event.source,
            "LID_HOOK_HOST": env.get("HOSTNAME") or socket.gethostname(),
            "LID_HOOK_LID_CLOSED": _bool_str(snap.lid_closed),
            "LID_HOOK_DOCKED": _bool_str(snap.external_display_connected),
            "LID_HOOK_ON_AC": _bool_str(snap.on_ac_power),
            "LID_HOOK_NETWORK_ONLINE": _bool_str(snap.network_online),
        }
    )
    return env


def _send_http_once(
    url: str,
    method: str,
    headers: dict[str, str],
    body_bytes: bytes | None,
    timeout: float,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        code = int(resp.getcode() or 0)
        return code, f"HTTP {code}"


def _terminate_process_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


async def _wait_or_abort(
    coro: Any,
    timeout: float,
    abort_event: asyncio.Event | None,
) -> tuple[str, Any]:
    """Await coro with timeout and optional abort_event cancellation."""
    task = asyncio.ensure_future(coro)
    abort_task: asyncio.Task[bool] | None = None
    wait_set: set[asyncio.Task[Any]] = {task}
    if abort_event is not None:
        if abort_event.is_set():
            task.cancel()
            return "aborted", None
        abort_task = asyncio.create_task(abort_event.wait())
        wait_set.add(abort_task)

    done, pending = await asyncio.wait(
        wait_set,
        timeout=max(0.01, timeout),
        return_when=asyncio.FIRST_COMPLETED,
    )
    for p in pending:
        p.cancel()
    for p in pending:
        try:
            await p
        except (asyncio.CancelledError, Exception):
            pass

    if abort_task is not None and abort_task in done:
        return "aborted", None
    if task in done:
        return "done", task.result()
    return "timeout", None


async def run_command_hook(
    hook: HookConfig,
    event: LifecycleEvent,
    *,
    timeout: float,
    abort_event: asyncio.Event | None = None,
) -> HookResult:
    start = time.monotonic()
    env = build_hook_env(hook, event)

    if hook.command is not None:
        argv = [expand_vars(part, env, allow_missing=True) for part in hook.command]
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
        label = argv[0]
    elif hook.shell_command is not None:
        proc = await asyncio.create_subprocess_shell(
            hook.shell_command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
        label = "shell"
    else:  # pragma: no cover - guarded by config validation
        return HookResult(hook.name, "failed", 0.0, "no command configured")

    outcome, _ = await _wait_or_abort(proc.communicate(), timeout, abort_event)
    if outcome in ("timeout", "aborted"):
        _terminate_process_group(proc.pid, signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=0.5)
        except asyncio.TimeoutError:
            _terminate_process_group(proc.pid, signal.SIGKILL)
            await proc.wait()
        ms = (time.monotonic() - start) * 1000.0
        return HookResult(hook.name, outcome, ms, f"{outcome} running {label}")

    rc = proc.returncode or 0
    ms = (time.monotonic() - start) * 1000.0
    if rc == 0:
        return HookResult(hook.name, "ok", ms, f"exit 0 ({label})")
    return HookResult(hook.name, "failed", ms, f"exit {rc} ({label})")


async def run_webhook_hook(
    hook: HookConfig,
    event: LifecycleEvent,
    *,
    timeout: float,
    abort_event: asyncio.Event | None = None,
) -> HookResult:
    assert hook.webhook is not None
    wh = hook.webhook
    start = time.monotonic()
    deadline = start + max(0.05, timeout)
    env = build_hook_env(hook, event)

    url = expand_vars(wh.url, env, allow_missing=True)
    safe_url = redact_url(url)
    headers = {k: expand_vars(v, env, allow_missing=True) for k, v in wh.headers.items()}
    body_bytes: bytes | None = None
    if wh.body is not None:
        expanded_body = expand_vars(wh.body, env, allow_missing=True)
        body_bytes = expanded_body.encode("utf-8")

    attempts = wh.retries + 1
    last_err = ""

    for attempt in range(1, attempts + 1):
        if abort_event is not None and abort_event.is_set():
            return HookResult(hook.name, "aborted", (time.monotonic() - start) * 1000.0, safe_url)

        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            return HookResult(
                hook.name,
                "timeout",
                (time.monotonic() - start) * 1000.0,
                f"budget exhausted before attempt {attempt} ({safe_url})",
            )

        try:
            code, detail = await asyncio.to_thread(
                _send_http_once,
                url,
                wh.method,
                headers,
                body_bytes,
                remaining,
            )
            ms = (time.monotonic() - start) * 1000.0
            return HookResult(hook.name, "ok", ms, f"{detail} {safe_url}")
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code} {safe_url}"
            if exc.code < 500:
                ms = (time.monotonic() - start) * 1000.0
                return HookResult(hook.name, "failed", ms, last_err)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = f"{type(exc).__name__}: {exc} ({safe_url})"

        if attempt < attempts:
            remaining = deadline - time.monotonic()
            sleep_for = min(wh.retry_backoff_sec, max(0.0, remaining - 0.05))
            if sleep_for > 0:
                if abort_event is not None:
                    try:
                        await asyncio.wait_for(abort_event.wait(), timeout=sleep_for)
                        return HookResult(
                            hook.name,
                            "aborted",
                            (time.monotonic() - start) * 1000.0,
                            safe_url,
                        )
                    except asyncio.TimeoutError:
                        pass
                else:
                    await asyncio.sleep(sleep_for)

    ms = (time.monotonic() - start) * 1000.0
    status = "timeout" if time.monotonic() >= deadline else "failed"
    return HookResult(hook.name, status, ms, last_err or safe_url)


async def execute_hook(
    hook: HookConfig,
    event: LifecycleEvent,
    *,
    timeout: float,
    dry_run: bool = False,
    abort_event: asyncio.Event | None = None,
) -> HookResult:
    if dry_run:
        if hook.webhook is not None:
            detail = f"would {hook.webhook.method} {redact_url(hook.webhook.url)}"
        elif hook.command is not None:
            detail = f"would exec {list(hook.command)}"
        else:
            detail = f"would shell-exec {hook.shell_command!r}"
        return HookResult(hook.name, "dry_run", 0.0, detail)

    try:
        if hook.webhook is not None:
            return await run_webhook_hook(hook, event, timeout=timeout, abort_event=abort_event)
        return await run_command_hook(hook, event, timeout=timeout, abort_event=abort_event)
    except Exception as exc:
        log.exception("Unexpected error executing hook %s", hook.name)
        return HookResult(hook.name, "failed", 0.0, f"{type(exc).__name__}: {exc}")
