"""User service management for Linux (systemd --user) and macOS (launchd)."""

from __future__ import annotations

import os
import plistlib
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

SERVICE_NAME = "lid-hook.service"
LAUNCHD_LABEL = "com.pulkitmundra.lid-hook"


def resolve_executable() -> str:
    found = shutil.which("lid-hook")
    if found:
        return found
    return f"{sys.executable} -m lid_hook"


def systemd_unit_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "systemd" / "user" / SERVICE_NAME


def launchd_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def render_systemd_unit(executable: str | None = None, config_path: Path | None = None) -> str:
    exe = executable or resolve_executable()
    cmd_parts = shlex.split(exe) if " -m " in exe else [exe]
    cmd_parts.append("run")
    if config_path is not None:
        cmd_parts.extend(["--config", str(config_path)])
    exec_start = " ".join(shlex.quote(p) for p in cmd_parts)
    return (
        "[Unit]\n"
        "Description=lid-hook rootless lid-close and pre-sleep hook runner\n"
        "After=graphical-session.target network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"ExecStart={exec_start}\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "TimeoutStopSec=5\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def render_launchd_plist(executable: str | None = None, config_path: Path | None = None) -> bytes:
    exe = executable or resolve_executable()
    args = shlex.split(exe) if " -m " in exe else [exe]
    args.append("run")
    if config_path is not None:
        args.extend(["--config", str(config_path)])
    log_file = str(Path.home() / "Library" / "Logs" / "lid-hook.log")
    data = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": args,
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "StandardOutPath": log_file,
        "StandardErrorPath": log_file,
    }
    return plistlib.dumps(data, sort_keys=False)


def _run_ctl(argv: list[str]) -> tuple[int, str]:
    proc = subprocess.run(argv, capture_output=True, text=True, check=False)
    out = (proc.stdout + proc.stderr).strip()
    return proc.returncode, out


def service_install(
    *,
    config_path: Path | None = None,
    print_only: bool = False,
    platform_name: str | None = None,
) -> tuple[int, str]:
    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        content = render_systemd_unit(config_path=config_path)
        unit_file = systemd_unit_path()
        if print_only:
            return 0, f"# {unit_file}\n{content}"
        unit_file.parent.mkdir(parents=True, exist_ok=True)
        unit_file.write_text(content, encoding="utf-8")
        rc1, out1 = _run_ctl(["systemctl", "--user", "daemon-reload"])
        rc2, out2 = _run_ctl(["systemctl", "--user", "enable", "--now", SERVICE_NAME])
        msg = "\n".join(x for x in (f"Installed {unit_file}", out1, out2) if x)
        return (0 if rc1 == 0 and rc2 == 0 else 1), msg

    if plat == "darwin":
        content_bytes = render_launchd_plist(config_path=config_path)
        plist_file = launchd_plist_path()
        if print_only:
            return 0, f"# {plist_file}\n{content_bytes.decode('utf-8')}"
        plist_file.parent.mkdir(parents=True, exist_ok=True)
        plist_file.write_bytes(content_bytes)
        domain = f"gui/{os.getuid()}"
        _run_ctl(["launchctl", "bootout", domain, str(plist_file)])
        rc, out = _run_ctl(["launchctl", "bootstrap", domain, str(plist_file)])
        msg = "\n".join(x for x in (f"Installed {plist_file}", out) if x)
        return rc, msg

    return 1, f"Service install not supported on platform {plat!r}"


def service_uninstall(*, platform_name: str | None = None) -> tuple[int, str]:
    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        unit_file = systemd_unit_path()
        rc, out = _run_ctl(["systemctl", "--user", "disable", "--now", SERVICE_NAME])
        if unit_file.exists():
            unit_file.unlink()
        _run_ctl(["systemctl", "--user", "daemon-reload"])
        return 0 if rc == 0 or not out else rc, out or f"Removed {unit_file}"

    if plat == "darwin":
        plist_file = launchd_plist_path()
        domain = f"gui/{os.getuid()}"
        rc, out = _run_ctl(["launchctl", "bootout", domain, str(plist_file)])
        if plist_file.exists():
            plist_file.unlink()
        return 0 if rc == 0 or not plist_file.exists() else rc, out or f"Removed {plist_file}"

    return 1, f"Service uninstall not supported on platform {plat!r}"


def service_status(*, platform_name: str | None = None) -> tuple[int, str]:
    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        return _run_ctl(["systemctl", "--user", "status", SERVICE_NAME])
    if plat == "darwin":
        return _run_ctl(["launchctl", "print", f"gui/{os.getuid()}/{LAUNCHD_LABEL}"])
    return 1, f"Service status not supported on platform {plat!r}"
