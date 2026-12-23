"""Zero-dependency OS state probes and testable output parsers for Linux and macOS."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from lid_hook.events import PlatformSnapshot

_LINUX_INTERNAL_CONNECTOR_PREFIXES = ("eDP-", "LVDS-", "DSI-")
_CLAMSHELL_RE = re.compile(r'"AppleClamshellState"\s*=\s*(Yes|No)')


def linux_external_display_connected(drm_root: Path = Path("/sys/class/drm")) -> bool | None:
    """Return True if any non-internal DRM connector reports 'connected'."""
    if not drm_root.exists():
        return None
    saw_any = False
    for status_file in sorted(drm_root.glob("card*-*/status")):
        connector = status_file.parent.name
        # Connector dir looks like "card1-HDMI-A-1" or "card0-eDP-1"
        parts = connector.split("-", 1)
        conn_name = parts[1] if len(parts) == 2 else connector
        saw_any = True
        if conn_name.startswith(_LINUX_INTERNAL_CONNECTOR_PREFIXES):
            continue
        try:
            state = status_file.read_text(encoding="utf-8").strip().lower()
        except OSError:
            continue
        if state == "connected":
            return True
    return False if saw_any else None


def linux_on_ac_power(power_root: Path = Path("/sys/class/power_supply")) -> bool | None:
    """Return True if any Mains power supply reports online=1."""
    if not power_root.exists():
        return None
    saw_mains = False
    for entry in sorted(power_root.iterdir()):
        type_file = entry / "type"
        online_file = entry / "online"
        try:
            supply_type = type_file.read_text(encoding="utf-8").strip()
            if supply_type != "Mains":
                continue
            saw_mains = True
            if online_file.read_text(encoding="utf-8").strip() == "1":
                return True
        except OSError:
            continue
    return False if saw_mains else None


def linux_network_online(
    net_root: Path = Path("/sys/class/net"),
    route_file: Path = Path("/proc/net/route"),
) -> bool | None:
    """Fast local check for a non-loopback UP interface with a default route."""
    if not route_file.exists():
        return None
    has_default_route = False
    default_ifaces: set[str] = set()
    try:
        lines = route_file.read_text(encoding="utf-8").splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        cols = line.split()
        if len(cols) >= 4 and cols[1] == "00000000":
            has_default_route = True
            default_ifaces.add(cols[0])
    if not has_default_route:
        return False
    if not net_root.exists():
        return True
    for iface in default_ifaces:
        if iface == "lo":
            continue
        oper_file = net_root / iface / "operstate"
        try:
            if oper_file.read_text(encoding="utf-8").strip().lower() in ("up", "unknown"):
                return True
        except OSError:
            continue
    return False


def linux_probe(lid_closed: bool | None = None) -> PlatformSnapshot:
    return PlatformSnapshot(
        lid_closed=lid_closed,
        external_display_connected=linux_external_display_connected(),
        on_ac_power=linux_on_ac_power(),
        network_online=linux_network_online(),
    )


def parse_macos_clamshell(ioreg_output: str) -> bool | None:
    match = _CLAMSHELL_RE.search(ioreg_output)
    if not match:
        return None
    return match.group(1) == "Yes"


def parse_macos_ac_power(pmset_output: str) -> bool | None:
    if "AC Power" in pmset_output:
        return True
    if "Battery Power" in pmset_output:
        return False
    return None


def parse_macos_external_display(profiler_json: str) -> bool | None:
    try:
        data = json.loads(profiler_json)
    except json.JSONDecodeError:
        return None
    gpus = data.get("SPDisplaysDataType")
    if not isinstance(gpus, list):
        return None
    saw_display = False
    for gpu in gpus:
        displays = gpu.get("spdisplays_ndrvs", []) if isinstance(gpu, dict) else []
        for disp in displays:
            if not isinstance(disp, dict):
                continue
            saw_display = True
            conn = str(disp.get("spdisplays_connection_type", "")).lower()
            builtin = str(disp.get("spdisplays_builtin", "")).lower()
            if conn and "internal" not in conn:
                return True
            if builtin and builtin != "spdisplays_yes":
                return True
    return False if saw_display else None


def parse_macos_network_online(route_output: str) -> bool | None:
    if "interface:" in route_output:
        return True
    if "not in table" in route_output.lower():
        return False
    return None


def _run_cmd(argv: list[str], timeout: float = 2.0) -> str:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout + "\n" + proc.stderr
    except (OSError, subprocess.TimeoutExpired):
        return ""


def macos_network_online() -> bool | None:
    return parse_macos_network_online(_run_cmd(["route", "-n", "get", "default"]))


def macos_probe(lid_closed: bool | None = None) -> PlatformSnapshot:
    lid = lid_closed
    if lid is None:
        lid = parse_macos_clamshell(
            _run_cmd(["ioreg", "-r", "-k", "AppleClamshellState", "-d", "4"])
        )
    on_ac = parse_macos_ac_power(_run_cmd(["pmset", "-g", "batt"]))
    ext = parse_macos_external_display(
        _run_cmd(["system_profiler", "SPDisplaysDataType", "-json"], timeout=4.0)
    )
    net = macos_network_online()
    return PlatformSnapshot(
        lid_closed=lid,
        external_display_connected=ext,
        on_ac_power=on_ac,
        network_online=net,
    )
