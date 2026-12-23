"""TOML configuration loading, strict validation, env expansion, and redaction."""

from __future__ import annotations

import os
import re
import socket
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from lid_hook.events import PowerMode, Trigger

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib


class ConfigError(ValueError):
    """Raised when lid-hook configuration is missing or invalid."""


_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_VALID_LOG_LEVELS = frozenset({"debug", "info", "warn", "warning", "error"})
_VALID_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"})
_TOP_LEVEL_KEYS = frozenset({"general", "hook"})
_GENERAL_KEYS = frozenset({"log_level", "max_total_timeout_sec", "dedupe_window_sec", "env_file"})
_HOOK_KEYS = frozenset(
    {
        "name",
        "on",
        "skip_if_docked",
        "power",
        "require_network",
        "wait_for_network_sec",
        "timeout_sec",
        "command",
        "shell_command",
        "webhook",
        "env",
    }
)
_WEBHOOK_KEYS = frozenset({"url", "method", "headers", "body", "retries", "retry_backoff_sec"})
_SENSITIVE_HEADER_KEYS = frozenset(
    {"authorization", "proxy-authorization", "x-api-key", "api-key", "x-auth-token", "cookie"}
)
_SENSITIVE_QUERY_KEYS = frozenset(
    {"token", "key", "api_key", "apikey", "secret", "password", "auth"}
)


@dataclass(frozen=True)
class WebhookConfig:
    url: str
    method: str = "POST"
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    retries: int = 1
    retry_backoff_sec: float = 0.5


@dataclass(frozen=True)
class HookConfig:
    name: str
    on: tuple[Trigger, ...]
    skip_if_docked: bool = False
    power: PowerMode = PowerMode.ANY
    require_network: bool = False
    wait_for_network_sec: float = 0.0
    timeout_sec: float = 6.0
    command: tuple[str, ...] | None = None
    shell_command: str | None = None
    webhook: WebhookConfig | None = None
    env: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class GeneralConfig:
    log_level: str = "info"
    max_total_timeout_sec: float = 20.0
    dedupe_window_sec: float = 10.0
    env_file: Path | None = None


@dataclass(frozen=True)
class AppConfig:
    general: GeneralConfig = field(default_factory=GeneralConfig)
    hooks: tuple[HookConfig, ...] = ()
    path: Path | None = None
    warnings: tuple[str, ...] = ()

    @property
    def uses_lid_events(self) -> bool:
        return any(Trigger.LID_CLOSE in h.on or Trigger.LID_OPEN in h.on for h in self.hooks)

    @property
    def uses_sleep_events(self) -> bool:
        return any(Trigger.PRE_SLEEP in h.on or Trigger.POST_WAKE in h.on for h in self.hooks)


def default_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "lid-hook" / "config.toml"


def load_env_file(path: Path) -> tuple[dict[str, str], list[str]]:
    """Parse KEY=VALUE lines from an optional env file without shell evaluation."""
    warnings: list[str] = []
    values: dict[str, str] = {}
    expanded = path.expanduser()
    if not expanded.exists():
        raise ConfigError(f"env_file does not exist: {expanded}")
    try:
        mode = stat.S_IMODE(expanded.stat().st_mode)
        if mode & (stat.S_IRGRP | stat.S_IROTH):
            warnings.append(
                f"env_file {expanded} is readable by group/others ({oct(mode)}); consider chmod 600"
            )
    except OSError:
        pass

    for idx, raw_line in enumerate(expanded.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ConfigError(f"Invalid line {idx} in env_file {expanded}: expected KEY=VALUE")
        key, val = line.split("=", 1)
        key = key.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            raise ConfigError(f"Invalid variable name {key!r} on line {idx} in {expanded}")
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        values[key] = val
    return values, warnings


def expand_vars(value: str, env_map: dict[str, str], *, allow_missing: bool = False) -> str:
    """Substitute ${VAR} placeholders from env_map."""
    missing: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in env_map:
            return env_map[key]
        if allow_missing:
            return match.group(0)
        missing.append(key)
        return match.group(0)

    result = _ENV_VAR_RE.sub(_replace, value)
    if missing:
        joined = ", ".join(sorted(set(missing)))
        raise ConfigError(f"Missing environment variable(s): {joined}")
    return result


def redact_url(url: str) -> str:
    """Redact credentials and token-like query params from URLs before logging."""
    try:
        parsed = urlparse(url)
    except Exception:
        return "<invalid-url>"
    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"***@{host_part}"
    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [(k, "***" if k.lower() in _SENSITIVE_QUERY_KEYS else v) for k, v in pairs]
        query = urlencode(redacted_pairs)
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, ""))


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of headers with sensitive values masked."""
    return {k: ("***" if k.lower() in _SENSITIVE_HEADER_KEYS else v) for k, v in headers.items()}


def _check_unknown_keys(mapping: dict[str, Any], allowed: frozenset[str], ctx: str) -> None:
    unknown = set(mapping.keys()) - allowed
    if unknown:
        names = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown key(s) in {ctx}: {names}")


def _parse_positive_float(val: Any, name: str, *, allow_zero: bool = False) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ConfigError(f"{name} must be a number")
    fval = float(val)
    if allow_zero:
        if fval < 0:
            raise ConfigError(f"{name} must be >= 0")
    elif fval <= 0:
        raise ConfigError(f"{name} must be > 0")
    return fval


def _parse_bool(val: Any, name: str) -> bool:
    if not isinstance(val, bool):
        raise ConfigError(f"{name} must be a boolean")
    return val


def parse_config_dict(
    raw: dict[str, Any],
    *,
    path: Path | None = None,
    environ: dict[str, str] | None = None,
) -> AppConfig:
    """Validate a parsed TOML dict into an AppConfig."""
    _check_unknown_keys(raw, _TOP_LEVEL_KEYS, "config root")
    warnings: list[str] = []

    raw_general = raw.get("general", {})
    if not isinstance(raw_general, dict):
        raise ConfigError("[general] must be a table")
    _check_unknown_keys(raw_general, _GENERAL_KEYS, "[general]")

    log_level = str(raw_general.get("log_level", "info")).lower()
    if log_level not in _VALID_LOG_LEVELS:
        raise ConfigError(
            f"general.log_level must be one of {sorted(_VALID_LOG_LEVELS)}, got {log_level!r}"
        )
    if log_level == "warning":
        log_level = "warn"

    max_total_timeout = _parse_positive_float(
        raw_general.get("max_total_timeout_sec", 20.0), "general.max_total_timeout_sec"
    )
    dedupe_window = _parse_positive_float(
        raw_general.get("dedupe_window_sec", 10.0),
        "general.dedupe_window_sec",
        allow_zero=True,
    )

    env_map: dict[str, str] = dict(os.environ if environ is None else environ)
    env_map.setdefault("HOSTNAME", socket.gethostname())
    env_file: Path | None = None
    if "env_file" in raw_general:
        if not isinstance(raw_general["env_file"], str) or not raw_general["env_file"].strip():
            raise ConfigError("general.env_file must be a non-empty string path")
        env_file = Path(raw_general["env_file"]).expanduser()
        file_vars, file_warnings = load_env_file(env_file)
        warnings.extend(file_warnings)
        # Process environment overrides env_file values
        merged = dict(file_vars)
        merged.update(env_map)
        env_map = merged

    general = GeneralConfig(
        log_level=log_level,
        max_total_timeout_sec=max_total_timeout,
        dedupe_window_sec=dedupe_window,
        env_file=env_file,
    )

    raw_hooks = raw.get("hook", [])
    if not isinstance(raw_hooks, list):
        raise ConfigError("Hooks must be defined as [[hook]] array of tables")

    hooks: list[HookConfig] = []
    seen_names: set[str] = set()
    for idx, item in enumerate(raw_hooks):
        ctx = f"hook[{idx}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{ctx} must be a table")
        _check_unknown_keys(item, _HOOK_KEYS, ctx)

        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"{ctx}.name must be a non-empty string")
        name = name.strip()
        if name in seen_names:
            raise ConfigError(f"Duplicate hook name: {name!r}")
        seen_names.add(name)

        raw_on = item.get("on")
        if not isinstance(raw_on, list) or not raw_on:
            raise ConfigError(f"{ctx}.on must be a non-empty list of triggers")
        triggers: list[Trigger] = []
        for trig in raw_on:
            if not isinstance(trig, str):
                raise ConfigError(f"{ctx}.on entries must be strings")
            try:
                triggers.append(Trigger(trig))
            except ValueError as exc:
                valid = ", ".join(t.value for t in Trigger)
                raise ConfigError(
                    f"{ctx}.on contains unknown trigger {trig!r} (valid: {valid})"
                ) from exc

        skip_if_docked = _parse_bool(item.get("skip_if_docked", False), f"{ctx}.skip_if_docked")
        require_network = _parse_bool(item.get("require_network", False), f"{ctx}.require_network")
        wait_for_network_sec = _parse_positive_float(
            item.get("wait_for_network_sec", 0.0),
            f"{ctx}.wait_for_network_sec",
            allow_zero=True,
        )
        timeout_sec = _parse_positive_float(item.get("timeout_sec", 6.0), f"{ctx}.timeout_sec")

        raw_power = item.get("power", "any")
        if not isinstance(raw_power, str):
            raise ConfigError(f"{ctx}.power must be a string")
        try:
            power = PowerMode(raw_power)
        except ValueError as exc:
            valid = ", ".join(p.value for p in PowerMode)
            raise ConfigError(f"{ctx}.power must be one of {valid}, got {raw_power!r}") from exc

        hook_env: dict[str, str] = {}
        raw_env = item.get("env", {})
        if not isinstance(raw_env, dict):
            raise ConfigError(f"{ctx}.env must be a table of strings")
        for ek, ev in raw_env.items():
            if not isinstance(ek, str) or not isinstance(ev, str):
                raise ConfigError(f"{ctx}.env keys and values must be strings")
            hook_env[ek] = expand_vars(ev, env_map, allow_missing=True)

        has_cmd = "command" in item
        has_shell = "shell_command" in item
        has_webhook = "webhook" in item
        action_count = sum((has_cmd, has_shell, has_webhook))
        if action_count != 1:
            raise ConfigError(
                f"{ctx} ({name!r}) must define exactly one of: command, shell_command, or webhook"
            )

        command: tuple[str, ...] | None = None
        shell_command: str | None = None
        webhook: WebhookConfig | None = None

        if has_cmd:
            raw_cmd = item["command"]
            if (
                not isinstance(raw_cmd, list)
                or not raw_cmd
                or not all(isinstance(part, str) and part for part in raw_cmd)
            ):
                raise ConfigError(f"{ctx}.command must be a non-empty list of non-empty strings")
            command = tuple(expand_vars(part, env_map, allow_missing=True) for part in raw_cmd)

        if has_shell:
            raw_shell = item["shell_command"]
            if not isinstance(raw_shell, str) or not raw_shell.strip():
                raise ConfigError(f"{ctx}.shell_command must be a non-empty string")
            shell_command = raw_shell

        if has_webhook:
            raw_wh = item["webhook"]
            if not isinstance(raw_wh, dict):
                raise ConfigError(f"{ctx}.webhook must be a table")
            _check_unknown_keys(raw_wh, _WEBHOOK_KEYS, f"{ctx}.webhook")
            raw_url = raw_wh.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                raise ConfigError(f"{ctx}.webhook.url must be a non-empty string")
            url = expand_vars(raw_url.strip(), env_map)
            parsed_url = urlparse(url)
            if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
                raise ConfigError(
                    f"{ctx}.webhook.url must be a valid http(s) URL, got {redact_url(url)!r}"
                )

            method = str(raw_wh.get("method", "POST")).upper()
            if method not in _VALID_HTTP_METHODS:
                raise ConfigError(
                    f"{ctx}.webhook.method must be one of {sorted(_VALID_HTTP_METHODS)}"
                )

            raw_headers = raw_wh.get("headers", {})
            if not isinstance(raw_headers, dict):
                raise ConfigError(f"{ctx}.webhook.headers must be a table of strings")
            headers: dict[str, str] = {}
            for hk, hv in raw_headers.items():
                if not isinstance(hk, str) or not isinstance(hv, str):
                    raise ConfigError(f"{ctx}.webhook.headers keys and values must be strings")
                headers[hk] = expand_vars(hv, env_map)

            body: str | None = None
            if "body" in raw_wh:
                if not isinstance(raw_wh["body"], str):
                    raise ConfigError(f"{ctx}.webhook.body must be a string")
                body = expand_vars(raw_wh["body"], env_map, allow_missing=True)

            retries = raw_wh.get("retries", 1)
            if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
                raise ConfigError(f"{ctx}.webhook.retries must be an integer >= 0")

            retry_backoff = _parse_positive_float(
                raw_wh.get("retry_backoff_sec", 0.5),
                f"{ctx}.webhook.retry_backoff_sec",
                allow_zero=True,
            )
            webhook = WebhookConfig(
                url=url,
                method=method,
                headers=headers,
                body=body,
                retries=retries,
                retry_backoff_sec=retry_backoff,
            )

        hooks.append(
            HookConfig(
                name=name,
                on=tuple(triggers),
                skip_if_docked=skip_if_docked,
                power=power,
                require_network=require_network,
                wait_for_network_sec=wait_for_network_sec,
                timeout_sec=timeout_sec,
                command=command,
                shell_command=shell_command,
                webhook=webhook,
                env=hook_env,
            )
        )

    return AppConfig(general=general, hooks=tuple(hooks), path=path, warnings=tuple(warnings))


def load_config(path: Path | None = None, *, environ: dict[str, str] | None = None) -> AppConfig:
    """Load and validate config.toml from disk."""
    cfg_path = (path or default_config_path()).expanduser()
    if not cfg_path.exists():
        raise ConfigError(f"Config file not found: {cfg_path} (run `lid-hook init` to create one)")
    try:
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Failed to parse TOML in {cfg_path}: {exc}") from exc
    return parse_config_dict(raw, path=cfg_path, environ=environ)


STARTER_CONFIG = """\
# lid-hook configuration
# Run `lid-hook doctor` to verify OS probes and inhibitor timeouts.
# Run `lid-hook test --event lid_close --dry-run` before installing as a service.

[general]
log_level = "info"
max_total_timeout_sec = 20.0
dedupe_window_sec = 10.0
# Optional secrets file (chmod 600 recommended):
# env_file = "~/.config/lid-hook/.env"

# Example 1: Send a webhook before Wi-Fi drops on lid close
# [[hook]]
# name = "notify-home-assistant"
# on = ["lid_close"]
# skip_if_docked = true
# power = "any"
# require_network = true
# Optional for post_wake/lid_open hooks while Wi-Fi reconnects (~5-10s):
# wait_for_network_sec = 10.0
# timeout_sec = 6.0
#
# [hook.webhook]
# url = "${HA_WEBHOOK_URL}"
# method = "POST"
# headers = { "Content-Type" = "application/json", "Authorization" = "Bearer ${HA_TOKEN}" }
# body = '{"event":"${LID_HOOK_EVENT}","host":"${LID_HOOK_HOST}"}'
# retries = 2
# retry_backoff_sec = 0.5

# Example 2: Run a safe argv command in your user session (PipeWire, BlueZ, SSH, VPN)
[[hook]]
name = "log-lid-close"
on = ["lid_close", "pre_sleep"]
skip_if_docked = false
power = "any"
timeout_sec = 5.0
command = ["logger", "-t", "lid-hook", "Preparing for sleep"]
"""
