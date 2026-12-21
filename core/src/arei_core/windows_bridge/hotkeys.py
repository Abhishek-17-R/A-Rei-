"""Win32 global hotkey availability probe for Emergency Stop conflict detection."""
from __future__ import annotations

import ctypes
from dataclasses import dataclass

_USER32 = ctypes.WinDLL("user32", use_last_error=True)

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
MOD_NOREPEAT = 0x4000

VK_CODES = {
    "F11": 0x7A,
    "F12": 0x7B,
    "PAUSE": 0x13,
}


@dataclass(frozen=True)
class HotkeyProbeResult:
    chord: str
    available: bool
    win32_error: int


def probe_hotkey(chord: str, probe_id: int = 0xBEEF) -> HotkeyProbeResult:
    """Test whether a global hotkey chord (e.g., 'Ctrl+Alt+F12') can be registered."""
    parts = [p.strip().upper() for p in chord.split("+") if p.strip()]
    modifiers = 0
    vk = 0
    for part in parts:
        if part in ("CTRL", "CONTROL"):
            modifiers |= MOD_CONTROL
        elif part == "ALT":
            modifiers |= MOD_ALT
        elif part == "SHIFT":
            modifiers |= MOD_SHIFT
        elif part == "WIN":
            modifiers |= MOD_WIN
        elif part in VK_CODES:
            vk = VK_CODES[part]
        elif len(part) == 1 and part.isalnum():
            vk = ord(part)
        else:
            return HotkeyProbeResult(chord=chord, available=False, win32_error=-1)

    if vk == 0:
        return HotkeyProbeResult(chord=chord, available=False, win32_error=-1)

    ctypes.set_last_error(0)
    ok = bool(_USER32.RegisterHotKey(None, probe_id, modifiers, vk))
    err = ctypes.get_last_error()
    if ok:
        _USER32.UnregisterHotKey(None, probe_id)
        return HotkeyProbeResult(chord=chord, available=True, win32_error=0)
    return HotkeyProbeResult(chord=chord, available=False, win32_error=int(err))
