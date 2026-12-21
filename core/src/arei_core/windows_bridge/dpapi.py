"""Windows DPAPI (CurrentUser) protection and secure byte-buffer helpers."""
from __future__ import annotations

import ctypes
import win32crypt

from .errors import VaultError

_DESCRIPTION = "A-Rei DPAPI Protected Secret"


def protect_bytes(plaintext: bytes, entropy: bytes | None = None) -> bytes:
    """Encrypt bytes using Windows DPAPI scoped to the current Windows user."""
    if not isinstance(plaintext, (bytes, bytearray)) or len(plaintext) == 0:
        raise VaultError("Plaintext must be non-empty bytes.")
    try:
        # CRYPTPROTECT_UI_FORBIDDEN (0x01) ensures no unexpected UI prompts during background crypto.
        return win32crypt.CryptProtectData(
            bytes(plaintext),
            _DESCRIPTION,
            entropy,
            None,
            None,
            0x01,
        )
    except Exception as exc:
        raise VaultError(f"DPAPI protection failed: {type(exc).__name__}") from exc


def unprotect_bytes(ciphertext: bytes, entropy: bytes | None = None) -> bytes:
    """Decrypt bytes protected by Windows DPAPI for the current Windows user."""
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) == 0:
        raise VaultError("Ciphertext must be non-empty bytes.")
    try:
        _, plaintext = win32crypt.CryptUnprotectData(
            bytes(ciphertext),
            entropy,
            None,
            None,
            0x01,
        )
        return plaintext
    except Exception as exc:
        raise VaultError(f"DPAPI unprotection failed: {type(exc).__name__}") from exc


def zero_bytearray(buf: bytearray) -> None:
    """Best-effort in-place zeroization of a mutable bytearray buffer."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    ctypes.memset((ctypes.c_char * len(buf)).from_buffer(buf), 0, len(buf))
