from lid_hook.config import HookConfig
from lid_hook.events import LifecycleEvent, PlatformSnapshot, PowerMode, Trigger
from lid_hook.guards import evaluate_guards


def _hook(**kwargs: object) -> HookConfig:
    defaults: dict[str, object] = {
        "name": "h",
        "on": (Trigger.LID_CLOSE,),
        "command": ("true",),
    }
    defaults.update(kwargs)
    return HookConfig(**defaults)  # type: ignore[arg-type]


def test_trigger_mismatch() -> None:
    ev = LifecycleEvent(Trigger.POST_WAKE, "test", PlatformSnapshot())
    ok, reason = evaluate_guards(_hook(), ev)
    assert (ok, reason) == (False, "trigger_mismatch:post_wake")


def test_skip_if_docked() -> None:
    hook = _hook(skip_if_docked=True)
    ev_docked = LifecycleEvent(
        Trigger.LID_CLOSE, "test", PlatformSnapshot(external_display_connected=True)
    )
    assert evaluate_guards(hook, ev_docked) == (False, "docked_external_display")

    ev_unknown = LifecycleEvent(
        Trigger.LID_CLOSE, "test", PlatformSnapshot(external_display_connected=None)
    )
    assert evaluate_guards(hook, ev_unknown) == (True, "matched")


def test_power_and_network_guards() -> None:
    ev = LifecycleEvent(
        Trigger.LID_CLOSE,
        "test",
        PlatformSnapshot(on_ac_power=False, network_online=False),
    )
    assert evaluate_guards(_hook(power=PowerMode.AC), ev) == (False, "on_battery")
    assert evaluate_guards(_hook(power=PowerMode.BATTERY), ev) == (True, "matched")
    assert evaluate_guards(_hook(require_network=True), ev) == (False, "network_offline")

    ev_ac = LifecycleEvent(
        Trigger.LID_CLOSE,
        "test",
        PlatformSnapshot(on_ac_power=True, network_online=True),
    )
    assert evaluate_guards(_hook(power=PowerMode.BATTERY), ev_ac) == (False, "on_ac_power")
    assert evaluate_guards(_hook(power=PowerMode.AC, require_network=True), ev_ac) == (
        True,
        "matched",
    )
