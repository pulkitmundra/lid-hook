"""CLI entry point for lid-hook."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys
from pathlib import Path

from lid_hook import __version__
from lid_hook.backends import get_backend
from lid_hook.config import STARTER_CONFIG, ConfigError, default_config_path, load_config
from lid_hook.engine import LidHookEngine
from lid_hook.events import LifecycleEvent, Trigger
from lid_hook.service import service_install, service_status, service_uninstall


def _configure_logging(level_name: str) -> None:
    level = getattr(
        logging, "WARNING" if level_name == "warn" else level_name.upper(), logging.INFO
    )
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def _cmd_init(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else default_config_path()
    if cfg_path.exists() and not args.force:
        print(f"Config already exists: {cfg_path} (use --force to overwrite)", file=sys.stderr)
        return 1
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(STARTER_CONFIG, encoding="utf-8")
    try:
        os.chmod(cfg_path, 0o600)
    except OSError:
        pass
    print(f"Created {cfg_path} (mode 0600)")
    return 0


async def _cmd_doctor(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else default_config_path()
    has_failure = False

    print(f"lid-hook {__version__} doctor")
    try:
        cfg = load_config(cfg_path)
        print(f"[OK]   config: {cfg_path} ({len(cfg.hooks)} hook(s))")
        for w in cfg.warnings:
            print(f"[WARN] config warning: {w}")
    except ConfigError as exc:
        print(f"[FAIL] config: {exc}")
        has_failure = True

    try:
        backend = get_backend()
        print(f"[OK]   backend: {backend.name}")
        checks = await backend.doctor()
        for chk in checks:
            tag = "[WARN]" if chk.warning else ("[OK]  " if chk.ok else "[FAIL]")
            print(f"{tag} {chk.name}: {chk.detail}")
            if not chk.ok and not chk.warning:
                has_failure = True
    except Exception as exc:
        print(f"[FAIL] backend: {exc}")
        has_failure = True

    return 1 if has_failure else 0


async def _cmd_test(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    try:
        cfg = load_config(cfg_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    _configure_logging("debug" if args.verbose else cfg.general.log_level)
    backend = get_backend()
    snap = await backend.probe()
    trigger = Trigger(args.event)
    event = LifecycleEvent(trigger=trigger, source="cli-test", snapshot=snap)
    engine = LidHookEngine(
        cfg,
        max_budget_sec=backend.max_safe_timeout_sec(cfg.general.max_total_timeout_sec),
        network_check_fn=backend.network_online,
    )

    print(
        f"Testing trigger={trigger.value} dry_run={args.dry_run} "
        f"(lid_closed={snap.lid_closed}, docked={snap.external_display_connected}, "
        f"on_ac={snap.on_ac_power}, net={snap.network_online})"
    )
    results = await engine.handle_event(
        event,
        dry_run=args.dry_run,
        only_hook=args.hook,
        bypass_dedupe=True,
    )
    if not results:
        print("No hooks matched this trigger.")
        return 0

    exit_code = 0
    for res in results:
        print(f"  - {res.name}: {res.status} ({res.duration_ms:.0f}ms) {res.detail}")
        if res.status in ("failed", "timeout"):
            exit_code = 1
    return exit_code


async def _cmd_run(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    try:
        cfg = load_config(cfg_path)
    except ConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    _configure_logging("debug" if args.verbose else cfg.general.log_level)
    for w in cfg.warnings:
        logging.getLogger("lid_hook").warning("%s", w)

    backend = get_backend()
    budget = backend.max_safe_timeout_sec(cfg.general.max_total_timeout_sec)
    engine = LidHookEngine(
        cfg,
        max_budget_sec=budget,
        network_check_fn=backend.network_online,
    )
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:  # pragma: no cover
            pass

    await backend.run(engine, stop_event)
    return 0


def _cmd_service(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config).expanduser() if args.config else None
    if args.service_action == "install":
        rc, msg = service_install(config_path=cfg_path, print_only=args.print_only)
    elif args.service_action == "uninstall":
        rc, msg = service_uninstall()
    else:
        rc, msg = service_status()
    if msg:
        print(msg)
    return rc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lid-hook",
        description=(
            "Rootless Linux (systemd-logind) and macOS (IOKit) daemon that runs user "
            "commands and webhooks on lid-close, pre-sleep, lid-open, and post-wake."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Create starter config.toml (mode 0600)")
    p_init.add_argument("--config", help="Custom config file path")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config")

    p_run = sub.add_parser("run", help="Run foreground daemon")
    p_run.add_argument("--config", help="Custom config file path")
    p_run.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    p_test = sub.add_parser("test", help="Evaluate guards and test hooks without closing the lid")
    p_test.add_argument("--config", help="Custom config file path")
    p_test.add_argument(
        "--event",
        choices=[t.value for t in Trigger],
        default=Trigger.LID_CLOSE.value,
        help="Trigger to simulate (default: lid_close)",
    )
    p_test.add_argument("--hook", help="Run only the named hook")
    p_test.add_argument("--dry-run", action="store_true", help="Preview without executing")
    p_test.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    p_doctor = sub.add_parser("doctor", help="Check config, OS probes, and inhibitor budgets")
    p_doctor.add_argument("--config", help="Custom config file path")

    p_svc = sub.add_parser("service", help="Manage systemd --user / launchd service")
    p_svc.add_argument("service_action", choices=["install", "uninstall", "status"])
    p_svc.add_argument("--config", help="Custom config file path")
    p_svc.add_argument(
        "--print-only",
        action="store_true",
        help="Print unit/plist contents without writing or enabling",
    )

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "init":
        raise SystemExit(_cmd_init(args))
    if args.command == "doctor":
        raise SystemExit(asyncio.run(_cmd_doctor(args)))
    if args.command == "test":
        raise SystemExit(asyncio.run(_cmd_test(args)))
    if args.command == "run":
        raise SystemExit(asyncio.run(_cmd_run(args)))
    if args.command == "service":
        raise SystemExit(_cmd_service(args))
    parser.error(f"Unknown command: {args.command}")  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    main()
