import json
from pathlib import Path

from lid_hook.backends.probes import (
    linux_external_display_connected,
    linux_network_online,
    linux_on_ac_power,
    parse_macos_ac_power,
    parse_macos_clamshell,
    parse_macos_external_display,
    parse_macos_network_online,
)


def test_linux_display_probe(tmp_path: Path) -> None:
    drm = tmp_path / "drm"
    (drm / "card0-eDP-1").mkdir(parents=True)
    (drm / "card0-eDP-1" / "status").write_text("connected\n")
    (drm / "card0-HDMI-A-1").mkdir(parents=True)
    (drm / "card0-HDMI-A-1" / "status").write_text("disconnected\n")
    assert linux_external_display_connected(drm) is False

    (drm / "card0-HDMI-A-1" / "status").write_text("connected\n")
    assert linux_external_display_connected(drm) is True


def test_linux_power_and_network_probes(tmp_path: Path) -> None:
    ps = tmp_path / "power_supply"
    (ps / "BAT0").mkdir(parents=True)
    (ps / "BAT0" / "type").write_text("Battery\n")
    (ps / "BAT0" / "online").write_text("1\n")
    (ps / "ADP1").mkdir(parents=True)
    (ps / "ADP1" / "type").write_text("Mains\n")
    (ps / "ADP1" / "online").write_text("0\n")
    assert linux_on_ac_power(ps) is False
    (ps / "ADP1" / "online").write_text("1\n")
    assert linux_on_ac_power(ps) is True

    net = tmp_path / "net"
    (net / "wlan0").mkdir(parents=True)
    (net / "wlan0" / "operstate").write_text("up\n")
    route = tmp_path / "route"
    route.write_text("Iface\tDestination\tGateway\tFlags\nwlan0\t00000000\t0101A8C0\t0003\n")
    assert linux_network_online(net, route) is True

    (net / "wlan0" / "operstate").write_text("down\n")
    assert linux_network_online(net, route) is False


def test_macos_parsers() -> None:
    assert parse_macos_clamshell('  "AppleClamshellState" = Yes\n') is True
    assert parse_macos_clamshell('  "AppleClamshellState" = No\n') is False
    assert parse_macos_clamshell("nothing") is None

    assert parse_macos_ac_power("Now drawing from 'AC Power'\n") is True
    assert parse_macos_ac_power("Now drawing from 'Battery Power'\n") is False
    assert parse_macos_ac_power("unknown") is None

    internal_only = json.dumps(
        {
            "SPDisplaysDataType": [
                {
                    "spdisplays_ndrvs": [
                        {
                            "spdisplays_connection_type": "spdisplays_internal",
                            "spdisplays_builtin": "spdisplays_yes",
                        }
                    ]
                }
            ]
        }
    )
    with_ext = json.dumps(
        {
            "SPDisplaysDataType": [
                {
                    "spdisplays_ndrvs": [
                        {
                            "spdisplays_connection_type": "spdisplays_internal",
                            "spdisplays_builtin": "spdisplays_yes",
                        },
                        {"spdisplays_connection_type": "spdisplays_displayport"},
                    ]
                }
            ]
        }
    )
    assert parse_macos_external_display(internal_only) is False
    assert parse_macos_external_display(with_ext) is True
    assert parse_macos_network_online("   interface: en0\n") is True
    assert parse_macos_network_online("route: writing to routing socket: not in table\n") is False
