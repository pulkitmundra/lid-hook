import plistlib
from pathlib import Path

from lid_hook.cli import build_parser, main
from lid_hook.service import render_launchd_plist, render_systemd_unit, service_install


def test_render_systemd_unit() -> None:
    unit = render_systemd_unit(
        executable="/usr/local/bin/lid-hook", config_path=Path("/tmp/c.toml")
    )
    assert "ExecStart=/usr/local/bin/lid-hook run --config /tmp/c.toml" in unit
    assert "WantedBy=default.target" in unit


def test_render_launchd_plist() -> None:
    raw = render_launchd_plist(executable="/opt/homebrew/bin/lid-hook")
    data = plistlib.loads(raw)
    assert data["Label"] == "com.pulkitmundra.lid-hook"
    assert data["ProgramArguments"] == ["/opt/homebrew/bin/lid-hook", "run"]
    assert data["RunAtLoad"] is True


def test_service_install_print_only() -> None:
    rc_l, out_l = service_install(print_only=True, platform_name="linux")
    assert rc_l == 0
    assert "lid-hook.service" in out_l

    rc_m, out_m = service_install(print_only=True, platform_name="darwin")
    assert rc_m == 0
    assert "com.pulkitmundra.lid-hook.plist" in out_m


def test_cli_init_and_dry_run_test(tmp_path: Path) -> None:
    cfg = tmp_path / "config.toml"
    try:
        main(["init", "--config", str(cfg)])
    except SystemExit as exc:
        assert exc.code == 0
    assert cfg.exists()

    parser = build_parser()
    args = parser.parse_args(["test", "--config", str(cfg), "--event", "lid_close", "--dry-run"])
    assert args.dry_run is True
