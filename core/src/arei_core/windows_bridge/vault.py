"""Windows Credential Manager vault wrapper scoped to A-Rei targets."""
from __future__ import annotations

import base64
import binascii
import os
import win32cred
import pywintypes

from .errors import VaultError

TARGET_PREFIX = "A-Rei:"
# Windows CRED_MAX_CREDENTIAL_BLOB_SIZE is 2560 bytes; pywin32 stores UTF-16LE (2B/char),
# and URL-safe base64 expands 3:4, so 960 raw bytes fits safely inside 2560 UTF-16LE bytes.
MAX_CREDENTIAL_BLOB_BYTES = 960


class CredentialVault:
    """Stores and retrieves owner/provider secrets via Windows Credential Manager."""

    def __init__(self, prefix: str = TARGET_PREFIX) -> None:
        if not prefix or ":" not in prefix:
            raise VaultError("Vault target prefix must be non-empty and end with ':'.")
        self._prefix = prefix

    def _target_name(self, key: str) -> str:
        clean = key.strip()
        if not clean or any(ch in clean for ch in ("\x00", "\r", "\n")):
            raise VaultError("Invalid credential key name.")
        return f"{self._prefix}{clean}"

    def set_secret(self, key: str, secret: bytes, username: str | None = None) -> None:
        """Persist a secret in Windows Credential Manager (local machine persistence)."""
        if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
            raise VaultError("Secret must be non-empty bytes.")
        if len(secret) > MAX_CREDENTIAL_BLOB_BYTES:
            raise VaultError(
                f"Secret exceeds Windows Credential Manager limit ({MAX_CREDENTIAL_BLOB_BYTES} bytes)."
            )
        target = self._target_name(key)
        owner_user = username or os.environ.get("USERNAME", "arei-owner")
        encoded_blob = base64.urlsafe_b64encode(bytes(secret)).decode("ascii")
        cred = {
            "Type": win32cred.CRED_TYPE_GENERIC,
            "TargetName": target,
            "CredentialBlob": encoded_blob,
            "Persist": win32cred.CRED_PERSIST_LOCAL_MACHINE,
            "UserName": owner_user,
        }
        try:
            win32cred.CredWrite(cred, 0)
        except pywintypes.error as exc:
            raise VaultError(f"CredWrite failed (win32={exc.winerror}).") from exc

    def get_secret(self, key: str) -> bytes | None:
        """Retrieve a secret by key, returning None if it does not exist."""
        target = self._target_name(key)
        try:
            cred = win32cred.CredRead(target, win32cred.CRED_TYPE_GENERIC, 0)
            blob = cred.get("CredentialBlob")
            if blob is None:
                return None
            raw_text = (
                blob.decode("utf-16-le") if isinstance(blob, (bytes, bytearray)) else str(blob)
            )
            try:
                return base64.b64decode(raw_text.encode("ascii"), altchars=b"-_", validate=True)
            except (binascii.Error, ValueError, UnicodeError) as exc:
                raise VaultError("Stored credential payload is malformed.") from exc
        except pywintypes.error as exc:
            # ERROR_NOT_FOUND = 1168
            if exc.winerror == 1168:
                return None
            raise VaultError(f"CredRead failed (win32={exc.winerror}).") from exc

    def delete_secret(self, key: str) -> bool:
        """Delete a stored credential; returns True if deleted, False if absent."""
        target = self._target_name(key)
        try:
            win32cred.CredDelete(target, win32cred.CRED_TYPE_GENERIC, 0)
            return True
        except pywintypes.error as exc:
            if exc.winerror == 1168:
                return False
            raise VaultError(f"CredDelete failed (win32={exc.winerror}).") from exc

    def list_keys(self) -> list[str]:
        """List stored key names under this vault prefix without exposing secret values."""
        try:
            creds = win32cred.CredEnumerate(f"{self._prefix}*", 0)
        except pywintypes.error as exc:
            if exc.winerror == 1168:
                return []
            raise VaultError(f"CredEnumerate failed (win32={exc.winerror}).") from exc
        return sorted(
            c["TargetName"][len(self._prefix) :]
            for c in creds
            if c.get("TargetName", "").startswith(self._prefix)
        )
