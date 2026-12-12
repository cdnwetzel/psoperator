"""R-301 window identity and focus verification before real input.

Before an executor injects mouse or keyboard input, the intended top-level
window must still exist, belong to the same process instance, be visible and
not minimized, own the foreground window (and the focused control for keyboard
input), sit on an interactive non-secure desktop, and run at or below the
executor's integrity level. Any missing reading fails closed.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol

from psoperator.perception.win32_fields import Win32FieldError, process_of
from psoperator.runtime.actions import Action, ActionKind

_INPUT_KINDS = frozenset(
    {
        ActionKind.CLICK,
        ActionKind.RIGHT_CLICK,
        ActionKind.DOUBLE_CLICK,
        ActionKind.TYPE,
        ActionKind.KEY,
    }
)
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
    if action.kind not in _INPUT_KINDS:
        return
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
        if action.kind not in _INPUT_KINDS:
            return
        hwnd = action.window_handle or self._default_hwnd
        obs = self._probe.observe(hwnd or 0)
        if self._expected_instance is None and obs.target_instance is not None:
            # Pin the process instance on first use so a recycled HWND fails later.
            self._expected_instance = obs.target_instance
        verify_focus(
            action, obs, default_hwnd=self._default_hwnd, expected_instance=self._expected_instance
        )


class Win32FocusProbe:
    """Read-only Win32 foreground, focus, desktop, and integrity reader."""

    def observe(self, hwnd: int) -> FocusObservation:
        import ctypes
        from ctypes import wintypes

        if os.name != "nt":
            raise FocusCheckError("Win32 focus verification requires Windows")
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.IsWindow.argtypes = [wintypes.HWND]
        user32.IsWindowVisible.argtypes = [wintypes.HWND]
        user32.IsIconic.argtypes = [wintypes.HWND]
        user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        user32.GetAncestor.restype = wintypes.HWND
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.c_void_p]
        user32.GetGUIThreadInfo.argtypes = [wintypes.DWORD, ctypes.c_void_p]
        user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        user32.OpenInputDesktop.restype = wintypes.HANDLE
        user32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        user32.CloseDesktop.argtypes = [wintypes.HANDLE]

        class _GuiInfo(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("flags", wintypes.DWORD),
                ("hwndActive", wintypes.HWND),
                ("hwndFocus", wintypes.HWND),
                ("hwndCapture", wintypes.HWND),
                ("hwndMenuOwner", wintypes.HWND),
                ("hwndMoveSize", wintypes.HWND),
                ("hwndCaret", wintypes.HWND),
                ("rcCaret", wintypes.RECT),
            ]

        alive = bool(hwnd) and bool(user32.IsWindow(hwnd))
        instance = None
        if alive:
            try:
                pid, started, _ = process_of(hwnd)
                instance = (pid, started)
            except Win32FieldError:
                alive = False

        def root(handle: int) -> int:
            return int(user32.GetAncestor(handle, 3) or 0) if handle else 0  # GA_ROOTOWNER

        fg = int(user32.GetForegroundWindow() or 0)
        focus = 0
        if fg:
            tid = user32.GetWindowThreadProcessId(fg, None)
            gui = _GuiInfo()
            gui.cbSize = ctypes.sizeof(_GuiInfo)
            if user32.GetGUIThreadInfo(tid, ctypes.byref(gui)):
                focus = int(gui.hwndFocus or 0)

        target_root = root(hwnd) if alive else 0
        pid = instance[0] if instance else None
        return FocusObservation(
            interactive_desktop=_on_interactive_desktop(user32),
            target_alive=alive,
            target_visible=bool(user32.IsWindowVisible(hwnd)) if alive else False,
            target_minimized=bool(user32.IsIconic(hwnd)) if alive else False,
            target_root=target_root,
            target_instance=instance,
            target_integrity=_process_integrity(pid) if pid else None,
            executor_integrity=_own_integrity(),
            foreground_root=root(fg),
            focus_root=root(focus),
        )


def _on_interactive_desktop(user32) -> bool:
    import ctypes
    from ctypes import wintypes

    desk = user32.OpenInputDesktop(0, False, 0x00020000)  # GENERIC_READ
    if not desk:
        return False
    try:
        needed = wintypes.DWORD(0)
        user32.GetUserObjectInformationW(desk, 2, None, 0, ctypes.byref(needed))
        if not needed.value:
            return False
        buf = ctypes.create_unicode_buffer(needed.value)
        if not user32.GetUserObjectInformationW(desk, 2, buf, needed.value, ctypes.byref(needed)):
            return False
        return buf.value.lower() == "default"
    finally:
        user32.CloseDesktop(desk)


def _process_integrity(pid: int | None) -> int | None:
    if os.name != "nt" or not pid:
        return None
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    proc = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not proc:
        return None
    try:
        return _token_integrity(proc)
    finally:
        kernel32.CloseHandle(proc)


def _own_integrity() -> int | None:
    if os.name != "nt":
        return None
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    return _token_integrity(kernel32.GetCurrentProcess())


def _token_integrity(process_handle: int) -> int | None:
    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetSidSubAuthorityCount.argtypes = [ctypes.c_void_p]
    advapi32.GetSidSubAuthority.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(process_handle, 0x0008, ctypes.byref(token)):
        return None
    try:
        buf = ctypes.create_string_buffer(256)
        ret = wintypes.DWORD(0)
        if not advapi32.GetTokenInformation(token, 25, buf, 256, ctypes.byref(ret)):
            return None
        sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        count = advapi32.GetSidSubAuthorityCount(sid)[0]
        sub = advapi32.GetSidSubAuthority(sid, count - 1)
        return int(ctypes.cast(sub, ctypes.POINTER(wintypes.DWORD))[0])
    finally:
        kernel32.CloseHandle(token)


__all__ = ["FocusCheckError", "FocusGuard", "FocusObservation", "Win32FocusProbe", "verify_focus"]
