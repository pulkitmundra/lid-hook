import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from lid_hook.config import HookConfig, WebhookConfig
from lid_hook.events import LifecycleEvent, PlatformSnapshot, Trigger
from lid_hook.runner import execute_hook, run_command_hook, run_webhook_hook


class _RecordingServer:
    def __init__(self, statuses: list[int]) -> None:
        self.statuses = list(statuses)
        self.calls: list[tuple[str, str, bytes]] = []
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                server_self.calls.append((self.command, self.path, body))
                code = server_self.statuses.pop(0) if server_self.statuses else 200
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, _fmt: str, *_args: object) -> None:
                return

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_RecordingServer":
        self.thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


async def test_command_success_and_env() -> None:
    hook = HookConfig(
        name="echo",
        on=(Trigger.LID_CLOSE,),
        command=(
            sys.executable,
            "-c",
            "import os; assert os.environ['LID_HOOK_EVENT']=='lid_close'",
        ),
    )
    ev = LifecycleEvent(Trigger.LID_CLOSE, "test", PlatformSnapshot(lid_closed=True))
    res = await run_command_hook(hook, ev, timeout=3.0)
    assert res.status == "ok"


async def test_command_timeout_and_abort() -> None:
    hook = HookConfig(
        name="slow",
        on=(Trigger.LID_CLOSE,),
        command=(sys.executable, "-c", "import time; time.sleep(5)"),
    )
    ev = LifecycleEvent(Trigger.LID_CLOSE, "test")
    res_to = await run_command_hook(hook, ev, timeout=0.15)
    assert res_to.status == "timeout"

    abort = asyncio.Event()

    async def _trigger_abort() -> None:
        await asyncio.sleep(0.08)
        abort.set()

    asyncio.create_task(_trigger_abort())
    res_ab = await run_command_hook(hook, ev, timeout=5.0, abort_event=abort)
    assert res_ab.status == "aborted"


async def test_webhook_retry_and_redaction() -> None:
    with _RecordingServer([502, 200]) as srv:
        hook = HookConfig(
            name="wh",
            on=(Trigger.LID_CLOSE,),
            webhook=WebhookConfig(
                url=f"http://127.0.0.1:{srv.port}/hook?token=supersecret",
                method="POST",
                headers={"Authorization": "Bearer secret"},
                body='{"event":"${LID_HOOK_EVENT}"}',
                retries=2,
                retry_backoff_sec=0.05,
            ),
        )
        ev = LifecycleEvent(Trigger.LID_CLOSE, "test")
        res = await run_webhook_hook(hook, ev, timeout=3.0)
        assert res.status == "ok"
        assert len(srv.calls) == 2
        assert srv.calls[0][2] == b'{"event":"lid_close"}'
        assert "supersecret" not in res.detail


async def test_webhook_4xx_no_retry_and_dry_run() -> None:
    with _RecordingServer([404, 200]) as srv:
        hook = HookConfig(
            name="wh404",
            on=(Trigger.LID_CLOSE,),
            webhook=WebhookConfig(
                url=f"http://127.0.0.1:{srv.port}/missing?token=secretvalue",
                retries=2,
                retry_backoff_sec=0.05,
            ),
        )
        ev = LifecycleEvent(Trigger.LID_CLOSE, "test")
        dry = await execute_hook(hook, ev, timeout=2.0, dry_run=True)
        assert dry.status == "dry_run"
        assert "secretvalue" not in dry.detail
        assert len(srv.calls) == 0

        res = await run_webhook_hook(hook, ev, timeout=2.0)
        assert res.status == "failed"
        assert len(srv.calls) == 1
