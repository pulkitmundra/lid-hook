import stat
from pathlib import Path

import pytest

from lid_hook.config import (
    ConfigError,
    load_config,
    load_env_file,
    parse_config_dict,
    redact_headers,
    redact_url,
)
from lid_hook.events import PowerMode, Trigger


def test_parse_valid_webhook_and_command() -> None:
    cfg = parse_config_dict(
        {
            "general": {
                "log_level": "warning",
                "max_total_timeout_sec": 15,
                "dedupe_window_sec": 0,
            },
            "hook": [
                {
                    "name": "wh",
                    "on": ["lid_close"],
                    "skip_if_docked": True,
                    "power": "battery",
                    "require_network": True,
                    "wait_for_network_sec": 8.5,
                    "timeout_sec": 4.5,
                    "webhook": {
                        "url": "https://example.com/hook?token=${MY_TOK}",
                        "method": "post",
                        "headers": {"Authorization": "Bearer ${MY_TOK}"},
                        "body": '{"host":"${LID_HOOK_HOST}"}',
                        "retries": 2,
                        "retry_backoff_sec": 0.25,
                    },
                },
                {
                    "name": "cmd",
                    "on": ["pre_sleep", "post_wake"],
                    "command": ["echo", "${LID_HOOK_EVENT}"],
                },
            ],
        },
        environ={"MY_TOK": "s3cr3t"},
    )
    assert cfg.general.log_level == "warn"
    assert cfg.uses_lid_events is True
    assert cfg.uses_sleep_events is True
    assert cfg.hooks[0].power is PowerMode.BATTERY
    assert cfg.hooks[0].wait_for_network_sec == 8.5
    assert cfg.hooks[0].on == (Trigger.LID_CLOSE,)
    assert cfg.hooks[0].webhook is not None
    assert cfg.hooks[0].webhook.method == "POST"
    assert cfg.hooks[0].webhook.url == "https://example.com/hook?token=s3cr3t"
    assert cfg.hooks[0].webhook.body == '{"host":"${LID_HOOK_HOST}"}'
    assert cfg.hooks[1].command == ("echo", "${LID_HOOK_EVENT}")


def test_rejects_unknown_keys_and_invalid_actions() -> None:
    with pytest.raises(ConfigError, match="Unknown key"):
        parse_config_dict({"bogus": 1})

    with pytest.raises(ConfigError, match="exactly one"):
        parse_config_dict(
            {
                "hook": [
                    {
                        "name": "both",
                        "on": ["lid_close"],
                        "command": ["true"],
                        "shell_command": "true",
                    }
                ]
            }
        )

    with pytest.raises(ConfigError, match="unknown trigger"):
        parse_config_dict({"hook": [{"name": "bad", "on": ["reboot"], "command": ["true"]}]})

    with pytest.raises(ConfigError, match="Duplicate hook name"):
        parse_config_dict(
            {
                "hook": [
                    {"name": "dup", "on": ["lid_close"], "command": ["true"]},
                    {"name": "dup", "on": ["pre_sleep"], "command": ["true"]},
                ]
            }
        )


def test_missing_env_var_in_webhook_url_fails() -> None:
    with pytest.raises(ConfigError, match="MISSING_URL_VAR"):
        parse_config_dict(
            {
                "hook": [
                    {
                        "name": "wh",
                        "on": ["lid_close"],
                        "webhook": {"url": "https://example.com/${MISSING_URL_VAR}"},
                    }
                ]
            },
            environ={},
        )


def test_env_file_loading_and_permission_warning(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("# comment\nAPI_TOKEN='abc123'\nURL=https://example.com\n")
    env_file.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IROTH)

    vals, warns = load_env_file(env_file)
    assert vals == {"API_TOKEN": "abc123", "URL": "https://example.com"}
    assert any("chmod 600" in w for w in warns)

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(
        f"""
[general]
env_file = "{env_file}"

[[hook]]
name = "wh"
on = ["lid_close"]
[hook.webhook]
url = "${{URL}}"
headers = {{ "Authorization" = "Bearer ${{API_TOKEN}}" }}
"""
    )
    cfg = load_config(cfg_path, environ={"API_TOKEN": "override"})
    assert cfg.hooks[0].webhook is not None
    assert cfg.hooks[0].webhook.headers["Authorization"] == "Bearer override"
    assert len(cfg.warnings) == 1


def test_redaction_helpers() -> None:
    assert (
        redact_url("https://user:pass@example.com/hook?token=abc&foo=bar&api_key=xyz")
        == "https://***@example.com/hook?token=%2A%2A%2A&foo=bar&api_key=%2A%2A%2A"
    )
    headers = redact_headers({"Authorization": "Bearer secret", "Content-Type": "application/json"})
    assert headers == {"Authorization": "***", "Content-Type": "application/json"}
