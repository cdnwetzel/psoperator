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


class Win32FocusProbe:
    """Read-only Win32 foreground, focus, desktop, and integrity reader."""

    def observe(self, hwnd: int) -> FocusObservation:
        import ctypes
        from ctypes import wintypes

        if os.name != "nt":
            raise FocusCheckError("Win32 focus verification requires Windows")
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        c, w = ctypes, wintypes
        _proto(user32, "IsWindow", w.BOOL, w.HWND)
        _proto(user32, "IsWindowVisible", w.BOOL, w.HWND)
        _proto(user32, "IsIconic", w.BOOL, w.HWND)
        _proto(user32, "GetAncestor", w.HWND, w.HWND, w.UINT)
        _proto(user32, "GetForegroundWindow", w.HWND)
        _proto(user32, "GetWindowThreadProcessId", w.DWORD, w.HWND, c.c_void_p)
        _proto(user32, "GetGUIThreadInfo", w.BOOL, w.DWORD, c.c_void_p)
        _proto(user32, "OpenInputDesktop", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        _proto(
            user32,
            "GetUserObjectInformationW",
            w.BOOL,
            w.HANDLE,
            c.c_int,
            c.c_void_p,
            w.DWORD,
            c.POINTER(w.DWORD),
        )
        _proto(user32, "CloseDesktop", w.BOOL, w.HANDLE)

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
            return int(user32.GetAncestor(handle, 2) or 0) if handle else 0  # GA_ROOT

        def instance_of(handle: int) -> tuple[int, int] | None:
            try:
                pid, started, _ = process_of(handle)
                return (pid, started)
            except Win32FieldError:
                return None

        fg = int(user32.GetForegroundWindow() or 0)
        focus = 0
        if fg:
            tid = user32.GetWindowThreadProcessId(fg, None)
            gui = _GuiInfo()
            gui.cbSize = ctypes.sizeof(_GuiInfo)
            if user32.GetGUIThreadInfo(tid, ctypes.byref(gui)):
                focus = int(gui.hwndFocus or 0)

        target_root = root(hwnd) if alive else 0
        fg_root = root(fg)
        fg_instance = instance_of(fg) if fg else None
        pid = instance[0] if instance else None
        pid_of_fg = fg_instance[0] if fg_instance else None
        return FocusObservation(
            interactive_desktop=_on_interactive_desktop(user32) and _session_connected(),
            target_alive=alive,
            target_visible=bool(user32.IsWindowVisible(hwnd)) if alive else False,
            target_minimized=bool(user32.IsIconic(target_root)) if target_root else False,
            target_root=target_root,
            target_instance=instance,
            target_integrity=_process_integrity(pid) if pid else None,
            executor_integrity=_own_integrity(),
            foreground_root=fg_root,
            focus_root=root(focus),
            foreground_instance=instance_of(fg) if fg else None,
            foreground_integrity=_process_integrity(pid_of_fg) if fg else None,
        )


def _on_interactive_desktop(user32) -> bool:
    import ctypes
    from ctypes import wintypes

    desk = user32.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
    if not desk:
        return False
    try:
        needed = wintypes.DWORD(0)
        user32.GetUserObjectInformationW(desk, 2, None, 0, ctypes.byref(needed))
        if not needed.value:
            return False
        buf = ctypes.create_unicode_buffer((needed.value + 1) // 2)
        if not user32.GetUserObjectInformationW(desk, 2, buf, needed.value, ctypes.byref(needed)):
            return False
        return buf.value.lower() == "default"
    finally:
        user32.CloseDesktop(desk)


def _session_connected() -> bool:
    """Fail closed when the RDP/console session is disconnected or unknown."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes as w

    wts = ctypes.WinDLL("wtsapi32", use_last_error=True)
    _proto(
        wts,
        "WTSQuerySessionInformationW",
        w.BOOL,
        w.HANDLE,
        w.DWORD,
        w.DWORD,
        w.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(w.DWORD),
    )
    _proto(wts, "WTSFreeMemory", None, ctypes.c_void_p)
    buf = ctypes.c_void_p()
    size = w.DWORD(0)
    # WTS_CURRENT_SESSION (0xFFFFFFFF), WTSConnectState (8), WTS_CONNECTED (0)
    if not wts.WTSQuerySessionInformationW(
        None, 0xFFFFFFFF, 8, ctypes.byref(buf), ctypes.byref(size)
    ):
        return False
    try:
        state = (
            int(ctypes.cast(buf, ctypes.POINTER(w.DWORD))[0])
            if buf.value and size.value >= 4
            else -1
        )
        return state == 0
    finally:
        if buf.value:
            wts.WTSFreeMemory(buf)


def _proto(dll, name: str, restype, *argtypes) -> None:
    fn = getattr(dll, name)
    fn.restype = restype
    fn.argtypes = list(argtypes)


def _process_integrity(pid: int | None) -> int | None:
    if os.name != "nt" or not pid:
        return None
    import ctypes
    from ctypes import wintypes as w

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _proto(kernel32, "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
    _proto(kernel32, "CloseHandle", w.BOOL, w.HANDLE)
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
    _proto(kernel32, "GetCurrentProcess", ctypes.c_void_p)
    return _token_integrity(kernel32.GetCurrentProcess())


def _token_integrity(process_handle: int) -> int | None:
    import ctypes
    from ctypes import wintypes as w

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _proto(advapi32, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE))
    _proto(
        advapi32,
        "GetTokenInformation",
        w.BOOL,
        w.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        w.DWORD,
        ctypes.POINTER(w.DWORD),
    )
    _proto(advapi32, "GetSidSubAuthorityCount", ctypes.POINTER(ctypes.c_ubyte), ctypes.c_void_p)
    _proto(advapi32, "GetSidSubAuthority", ctypes.POINTER(w.DWORD), ctypes.c_void_p, w.DWORD)
    _proto(kernel32, "CloseHandle", w.BOOL, w.HANDLE)
    token = w.HANDLE()
    if not advapi32.OpenProcessToken(process_handle, 0x0008, ctypes.byref(token)):
        return None
    try:
        buf = ctypes.create_string_buffer(256)
        ret = w.DWORD(0)
        if not advapi32.GetTokenInformation(token, 25, buf, 256, ctypes.byref(ret)):
            return None
        sid = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0]
        count_ptr = advapi32.GetSidSubAuthorityCount(sid) if sid else None
        if not count_ptr or count_ptr[0] == 0:
            return None
        sub = advapi32.GetSidSubAuthority(sid, count_ptr[0] - 1)
        return int(sub[0]) if sub else None
    finally:
        kernel32.CloseHandle(token)


__all__ = ["FocusCheckError", "FocusGuard", "FocusObservation", "Win32FocusProbe", "verify_focus"]
