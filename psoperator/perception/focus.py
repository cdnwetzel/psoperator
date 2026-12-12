"""R-301 window identity and focus verification before real input.

Before an executor injects mouse or keyboard input, the intended top-level
window must still exist, belong to the same process instance, be visible and
not minimized, own the foreground window (and the focused control for keyboard
input), sit on an interactive non-secure desktop, and run at or below the
executor's integrity level. Any missing reading fails closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from psoperator.runtime.actions import Action, ActionKind

_NON_INPUT_KINDS = frozenset({ActionKind.WAIT, ActionKind.DONE, ActionKind.FAIL})
_KEYBOARD_KINDS = frozenset({ActionKind.TYPE, ActionKind.KEY})


class FocusCheckError(RuntimeError):
    """Raised when window identity or focus cannot be verified for input."""


@dataclass(frozen=True)
class FocusObservation:
    """One point-in-time reading of the target window and foreground focus."""

    interactive_desktop: bool
    target_alive: bool
    target_visible: bool
    target_minimized: bool
    target_root: int
    target_instance: tuple[int, int] | None
    target_integrity: int | None
    executor_integrity: int | None
    foreground_root: int
    focus_root: int
    foreground_instance: tuple[int, int] | None = None
    foreground_integrity: int | None = None


class FocusProbe(Protocol):
    def observe(self, hwnd: int) -> FocusObservation: ...


def verify_focus(
    action: Action,
    observation: FocusObservation,
    *,
    default_hwnd: int | None = None,
    expected_instance: tuple[int, int] | None = None,
) -> None:
    """Pure R-301 check; raises :class:`FocusCheckError` on any mismatch."""
    if action.kind in _NON_INPUT_KINDS:
        return
    if default_hwnd is not None and action.window_handle not in (None, default_hwnd):
        raise FocusCheckError("action window_handle conflicts with the configured focus window")
    hwnd = action.window_handle or default_hwnd
    if not hwnd or hwnd <= 0:
        raise FocusCheckError(f"{action.kind.value} has no bound window_handle for focus check")
    if not observation.interactive_desktop:
        raise FocusCheckError("input desktop is locked or a secure desktop")
    if not observation.target_alive:
        raise FocusCheckError(f"target window {hwnd} is closed")
    if not observation.target_visible or observation.target_minimized:
        raise FocusCheckError(f"target window {hwnd} is hidden or minimized")
    if observation.target_instance is None or (
        expected_instance is not None and observation.target_instance != expected_instance
    ):
        raise FocusCheckError(f"target window {hwnd} process instance changed")
    if not observation.target_root or observation.foreground_root != observation.target_root:
        raise FocusCheckError(
            f"foreground window {observation.foreground_root} is not target {hwnd}"
        )
    if action.kind in _KEYBOARD_KINDS and (
        not observation.focus_root or observation.focus_root != observation.target_root
    ):
        raise FocusCheckError(
            f"keyboard focus {observation.focus_root} is not inside target {hwnd}"
        )
    if (
        observation.target_integrity is None
        or observation.executor_integrity is None
        or observation.target_integrity > observation.executor_integrity
    ):
        raise FocusCheckError("target window runs at a higher or unknown integrity level")
    if observation.foreground_root:
        if (
            observation.foreground_instance is None
            or observation.foreground_instance != observation.target_instance
        ):
            raise FocusCheckError("foreground window belongs to a different process instance")
        if (
            observation.foreground_integrity is None
            or observation.foreground_integrity > observation.executor_integrity
        ):
            raise FocusCheckError("foreground window runs at a higher or unknown integrity level")


class FocusGuard:
    """Executor-side callable bound to an optional window/process identity."""

    def __init__(
        self,
        probe: FocusProbe,
        default_hwnd: int | None = None,
        expected_instance: tuple[int, int] | None = None,
    ) -> None:
        self._probe = probe
        self._default_hwnd = default_hwnd
        self._expected_instance = expected_instance

    def __call__(self, action: Action) -> None:
        if action.kind in _NON_INPUT_KINDS:
            return
        if self._default_hwnd is not None and action.window_handle not in (
            None,
            self._default_hwnd,
        ):
            raise FocusCheckError("action window_handle conflicts with the configured focus window")
        hwnd = action.window_handle or self._default_hwnd
        if not hwnd or hwnd <= 0:
            raise FocusCheckError(f"{action.kind.value} has no bound window_handle for focus check")
        obs = self._probe.observe(hwnd)
        verify_focus(
            action, obs, default_hwnd=self._default_hwnd, expected_instance=self._expected_instance
        )
        if self._expected_instance is None:
            # Pin only after verification succeeds so a bad first probe cannot
            # poison the pinned identity; recycled HWNDs then fail closed.
            self._expected_instance = obs.target_instance


__all__ = ["FocusCheckError", "FocusGuard", "FocusObservation", "verify_focus"]
