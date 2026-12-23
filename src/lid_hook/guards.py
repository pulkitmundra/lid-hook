"""Pure guard evaluation rules for hooks."""

from __future__ import annotations

from lid_hook.config import HookConfig
from lid_hook.events import LifecycleEvent, PowerMode


def evaluate_guards(hook: HookConfig, event: LifecycleEvent) -> tuple[bool, str]:
    """Return (should_run, reason) for a hook against a lifecycle event."""
    if event.trigger not in hook.on:
        return False, f"trigger_mismatch:{event.trigger.value}"

    snap = event.snapshot

    if hook.skip_if_docked and snap.external_display_connected is True:
        return False, "docked_external_display"

    if hook.power is PowerMode.AC and snap.on_ac_power is False:
        return False, "on_battery"

    if hook.power is PowerMode.BATTERY and snap.on_ac_power is True:
        return False, "on_ac_power"

    if hook.require_network and snap.network_online is False:
        return False, "network_offline"

    return True, "matched"
