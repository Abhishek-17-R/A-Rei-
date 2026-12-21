"""M1.1 unit and integration tests for DPAPI, CredentialVault, Windows Hello, and Hotkeys."""
from __future__ import annotations

import asyncio
import secrets
from unittest.mock import AsyncMock, patch

import pytest
from winrt.windows.security.credentials.ui import (
    UserConsentVerificationResult,
    UserConsentVerifierAvailability,
)

from arei_core.windows_bridge import (
    MAX_CREDENTIAL_BLOB_BYTES,
    CredentialVault,
    HelloReadinessState,
    VaultError,
    VerificationOutcome,
    check_hello_status,
    map_availability,
    map_verification_result,
    probe_hotkey,
    protect_bytes,
    request_step_up_auth,
    unprotect_bytes,
    zero_bytearray,
)


def test_dpapi_roundtrip_and_entropy() -> None:
    secret = b"arei-m11-dpapi-secret-payload"
    entropy = b"arei-domain-entropy"
    ct = protect_bytes(secret, entropy=entropy)
    assert ct != secret
    assert unprotect_bytes(ct, entropy=entropy) == secret

    with pytest.raises(VaultError):
        unprotect_bytes(ct, entropy=b"wrong-entropy")
    with pytest.raises(VaultError):
        protect_bytes(b"")


def test_zero_bytearray() -> None:
    buf = bytearray(b"sensitive-key-material")
    zero_bytearray(buf)
    assert buf == bytearray(len(buf))


def test_credential_vault_crud_and_limits() -> None:
    vault = CredentialVault(prefix="A-Rei-Test-M11:")
    key = f"key-{secrets.token_hex(6)}"
    secret = secrets.token_bytes(32)
    try:
        vault.set_secret(key, secret)
        assert vault.get_secret(key) == secret
        assert key in vault.list_keys()
        assert vault.delete_secret(key) is True
        assert vault.get_secret(key) is None
        assert vault.delete_secret(key) is False

        with pytest.raises(VaultError):
            vault.set_secret(key, b"x" * (MAX_CREDENTIAL_BLOB_BYTES + 1))
        with pytest.raises(VaultError):
            vault.set_secret("bad\nkey", b"abc")
    finally:
        vault.delete_secret(key)


def test_windows_hello_live_readiness_separation() -> None:
    status = asyncio.run(check_hello_status())
    assert isinstance(status.api_available, bool)
    assert isinstance(status.owner_enrolled, bool)
    assert status.fallback_available is True

    # Verify strict distinction between API availability, enrollment, and verification
    unconfigured = map_availability(UserConsentVerifierAvailability.NOT_CONFIGURED_FOR_USER)
    assert unconfigured.api_available is True
    assert unconfigured.owner_enrolled is False
    assert unconfigured.readiness == HelloReadinessState.NOT_CONFIGURED_FOR_USER

    no_device = map_availability(UserConsentVerifierAvailability.DEVICE_NOT_PRESENT)
    assert no_device.api_available is True
    assert no_device.owner_enrolled is False

    avail = map_availability(UserConsentVerifierAvailability.AVAILABLE)
    assert avail.api_available is True
    assert avail.owner_enrolled is True
    assert avail.readiness == HelloReadinessState.ENROLLED_AND_AVAILABLE

    assert map_verification_result(UserConsentVerificationResult.VERIFIED) == VerificationOutcome.VERIFIED_HELLO
    assert map_verification_result(UserConsentVerificationResult.CANCELED) == VerificationOutcome.CANCELED
    assert (
        map_verification_result(UserConsentVerificationResult.RETRIES_EXHAUSTED)
        == VerificationOutcome.RETRIES_EXHAUSTED
    )


def test_windows_hello_fallback_when_unenrolled() -> None:
    unconfigured = map_availability(UserConsentVerifierAvailability.NOT_CONFIGURED_FOR_USER)
    with (
        patch("arei_core.windows_bridge.hello.check_hello_status", new=AsyncMock(return_value=unconfigured)),
        patch("arei_core.windows_bridge.hello.win32cred.CredUIPromptForCredentials", return_value=("owner", "pw", False)),
        patch("arei_core.windows_bridge.hello.win32security.LogonUser", return_value=12345),
        patch("arei_core.windows_bridge.hello.win32api.CloseHandle"),
    ):
        outcome, status = asyncio.run(request_step_up_auth("Authorize policy change"))
        assert status.owner_enrolled is False
        assert outcome == VerificationOutcome.VERIFIED_OS_FALLBACK

    # Wrong OS password must return FAILED, never VERIFIED_OS_FALLBACK
    with (
        patch("arei_core.windows_bridge.hello.check_hello_status", new=AsyncMock(return_value=unconfigured)),
        patch("arei_core.windows_bridge.hello.win32cred.CredUIPromptForCredentials", return_value=("owner", "bad", False)),
        patch("arei_core.windows_bridge.hello.win32security.LogonUser", side_effect=OSError("bad password")),
    ):
        outcome, _ = asyncio.run(request_step_up_auth("Authorize policy change"))
        assert outcome == VerificationOutcome.FAILED

    with (
        patch("arei_core.windows_bridge.hello.check_hello_status", new=AsyncMock(return_value=unconfigured)),
    ):
        outcome, _ = asyncio.run(request_step_up_auth("Authorize", allow_os_fallback=False))
        assert outcome == VerificationOutcome.DEVICE_UNAVAILABLE


def test_hotkey_probe_live_and_invalid() -> None:
    res_f12 = probe_hotkey("Ctrl+Alt+F12", probe_id=0xB112)
    res_f11 = probe_hotkey("Ctrl+Alt+F11", probe_id=0xB111)
    assert res_f12.available is True
    assert res_f11.available is True

    bad = probe_hotkey("Ctrl+Alt+UNKNOWNKEY")
    assert bad.available is False
