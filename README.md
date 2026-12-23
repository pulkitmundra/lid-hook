# lid-hook

Rootless **Linux (`systemd-logind`)** and **macOS (`IOKit`)** daemon that runs user-session commands and HTTP webhooks on **lid close**, **pre-sleep**, **lid open**, and **post-wake** - **before Wi-Fi disconnects**.

## Why not `/lib/systemd/system-sleep/`?

| Approach | Runs before Wi-Fi drops? | User D-Bus / PipeWire / BlueZ? | Skips docked clamshell? | Rootless? |
|---|---|---|---|---|
| `/lib/systemd/system-sleep/` | Races NetworkManager | No (runs as `root`) | Manual scripting | No |
| `systemd-inhibit` | One-off wrapper only | Yes | No | Yes |
| **`lid-hook`** | **Yes (inhibitor lock)** | **Yes (`systemd --user` / `launchd`)** | **Built-in guard** | **Yes** |

## Platform Support

| OS | Backend | Status |
|---|---|---|
| **Linux** (Ubuntu, Fedora, Arch, etc.) | `systemd-logind` via pure-Python `dbus-fast` (`handle-lid-switch` `block` + `sleep` `delay` inhibitors) | Supported |
| **macOS** | `IOKit` via stdlib `ctypes` (`IORegisterForSystemPower` + `IOAllowPowerChange`, zero `pyobjc`) | Experimental (mock-tested, hardware verification pending) |
| **Windows** | S0 Modern Standby tears down Wi-Fi/apps too aggressively for reliable pre-sleep webhooks | Out of scope for `v0.1.0` |

## Install

```bash
pipx install lid-hook
# or
uv tool install lid-hook
```

## Quick Start

```bash
lid-hook init
lid-hook doctor
lid-hook test --event lid_close --dry-run
lid-hook service install
```

Config lives at `~/.config/lid-hook/config.toml` (created with mode `0600`):

```toml
[general]
log_level = "info"
max_total_timeout_sec = 20.0
dedupe_window_sec = 10.0
# env_file = "~/.config/lid-hook/.env"

[[hook]]
name = "notify-home-assistant"
on = ["lid_close"]
skip_if_docked = true
power = "any"
require_network = true
# Optional for post_wake/lid_open hooks while Wi-Fi reconnects (~5-10s on Linux):
# wait_for_network_sec = 10.0
timeout_sec = 6.0

[hook.webhook]
url = "${HA_WEBHOOK_URL}"
method = "POST"
headers = { "Content-Type" = "application/json", "Authorization" = "Bearer ${HA_TOKEN}" }
body = '{"event":"${LID_HOOK_EVENT}","host":"${LID_HOOK_HOST}"}'
retries = 2
retry_backoff_sec = 0.5

[[hook]]
name = "disconnect-headphones"
on = ["lid_close", "pre_sleep"]
skip_if_docked = true
command = ["bluetoothctl", "disconnect", "AA:BB:CC:DD:EE:FF"]
timeout_sec = 5.0
```

## Real Hardware Trace (Ubuntu, Dell XPS 15 9530)

Measured via transient `systemd --user` units with `journalctl` + `NetworkManager`:

```text
14:38:18.948  lid_close webhook -> HTTP 200 (9ms), net=true, lid_closed=true
14:38:18.956  record-net cmd    -> wlp0s20f3 UP 192.168.29.143/24 (7ms)
14:38:18.9605 NetworkManager    -> sleep requested, begins deactivating wlp0s20f3
14:38:18.981  pre_sleep         -> deduplicated both hooks (ran 0.04s ago)
14:38:45.715  lid_open          -> fired + re-acquired handle-lid-switch lock
14:38:47.134  post_wake         -> fired + re-acquired sleep delay lock
```

Without holding `handle-lid-switch`, `NetworkManager` started tearing down Wi-Fi within ~100ms of `Lid closed.` on the same laptop. On wake, Wi-Fi took ~6 seconds to reconnect - use `wait_for_network_sec = 10.0` alongside `require_network = true` on `post_wake` webhooks.

## CLI Commands

- `lid-hook init [--force]` - Create starter `config.toml` (`0600`).
- `lid-hook doctor` - Check config, OS backend, `InhibitDelayMaxSec`, competing lid blockers, display/power/network probes.
- `lid-hook test [--event lid_close|pre_sleep|lid_open|post_wake] [--dry-run] [--hook NAME]` - Test guards and hooks without closing the lid.
- `lid-hook run [-v]` - Run the foreground daemon.
- `lid-hook service install|uninstall|status [--print-only]` - Manage `systemd --user` or macOS `launchd`.

## License

MIT
