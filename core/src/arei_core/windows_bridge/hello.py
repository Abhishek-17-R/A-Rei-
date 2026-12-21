"""Windows Hello (UserConsentVerifier) & OS Credential Fallback Wrapper.

Explicitly separates three distinct security states:
1. API/hardware availability
2. Owner enrollment & readiness
3. Live verification outcome (including CredUI OS-credential fallback)
"""
from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from enum import StrEnum

import win32api
import win32con
import win32cred
import win32security
from winrt.windows.security.credentials.ui import (
    UserConsentVerificationResult,
    UserConsentVerifier,
    UserConsentVerifierAvailability,
)

from .pipe_security import get_current_owner_sid


class HelloReadinessState(StrEnum):
    """Distinguishes hardware/API availability from owner enrollment."""

    ENROLLED_AND_AVAILABLE = "enrolled_and_available"
    NOT_CONFIGURED_FOR_USER = "not_configured_for_user"
    DEVICE_NOT_PRESENT = "device_not_present"
    DISABLED_BY_POLICY = "disabled_by_policy"
    DEVICE_BUSY = "device_busy"
    API_UNAVAILABLE = "api_unavailable"


class VerificationOutcome(StrEnum):
    """Outcome of a Tier 3 fresh step-up authentication attempt."""

    VERIFIED_HELLO = "verified_hello"
    VERIFIED_OS_FALLBACK = "verified_os_fallback"
    CANCELED = "canceled"
    RETRIES_EXHAUSTED = "retries_exhausted"
    DEVICE_UNAVAILABLE = "device_unavailable"
    FAILED = "failed"


@dataclass(frozen=True)
class HelloStatus:
    """Explicit separation of API presence, enrollment, and fallback readiness."""

    api_available: bool
    owner_enrolled: bool
    readiness: HelloReadinessState
    raw_availability: str
    fallback_available: bool = True


def map_availability(value: UserConsentVerifierAvailability) -> HelloStatus:
    """Map WinRT UserConsentVerifierAvailability into explicit security states."""
    mapping = {
        UserConsentVerifierAvailability.AVAILABLE: HelloStatus(
            api_available=True,
            owner_enrolled=True,
            readiness=HelloReadinessState.ENROLLED_AND_AVAILABLE,
            raw_availability="Available",
        ),
        UserConsentVerifierAvailability.DEVICE_NOT_PRESENT: HelloStatus(
            api_available=True,
            owner_enrolled=False,
            readiness=HelloReadinessState.DEVICE_NOT_PRESENT,
            raw_availability="DeviceNotPresent",
        ),
        UserConsentVerifierAvailability.NOT_CONFIGURED_FOR_USER: HelloStatus(
            api_available=True,
            owner_enrolled=False,
            readiness=HelloReadinessState.NOT_CONFIGURED_FOR_USER,
            raw_availability="NotConfiguredForUser",
        ),
        UserConsentVerifierAvailability.DISABLED_BY_POLICY: HelloStatus(
            api_available=True,
            owner_enrolled=False,
            readiness=HelloReadinessState.DISABLED_BY_POLICY,
            raw_availability="DisabledByPolicy",
        ),
        UserConsentVerifierAvailability.DEVICE_BUSY: HelloStatus(
            api_available=True,
            owner_enrolled=True,
            readiness=HelloReadinessState.DEVICE_BUSY,
            raw_availability="DeviceBusy",
        ),
    }
    return mapping.get(
        value,
        HelloStatus(
            api_available=False,
            owner_enrolled=False,
            readiness=HelloReadinessState.API_UNAVAILABLE,
            raw_availability=str(value),
        ),
    )


def map_verification_result(result: UserConsentVerificationResult) -> VerificationOutcome:
    """Map WinRT verification result without conflating availability with verification."""
    mapping = {
        UserConsentVerificationResult.VERIFIED: VerificationOutcome.VERIFIED_HELLO,
        UserConsentVerificationResult.CANCELED: VerificationOutcome.CANCELED,
        UserConsentVerificationResult.RETRIES_EXHAUSTED: VerificationOutcome.RETRIES_EXHAUSTED,
        UserConsentVerificationResult.DEVICE_NOT_PRESENT: VerificationOutcome.DEVICE_UNAVAILABLE,
        UserConsentVerificationResult.NOT_CONFIGURED_FOR_USER: VerificationOutcome.DEVICE_UNAVAILABLE,
        UserConsentVerificationResult.DISABLED_BY_POLICY: VerificationOutcome.DEVICE_UNAVAILABLE,
        UserConsentVerificationResult.DEVICE_BUSY: VerificationOutcome.DEVICE_UNAVAILABLE,
    }
    return mapping.get(result, VerificationOutcome.FAILED)


async def check_hello_status() -> HelloStatus:
    """Query Windows Hello readiness without triggering a user prompt."""
    try:
        avail = await UserConsentVerifier.check_availability_async()
        return map_availability(avail)
    except Exception as exc:
        return HelloStatus(
            api_available=False,
            owner_enrolled=False,
            readiness=HelloReadinessState.API_UNAVAILABLE,
            raw_availability=f"error:{type(exc).__name__}",
        )


def check_hello_status_sync() -> HelloStatus:
    """Synchronous helper for non-async callers."""
    return asyncio.run(check_hello_status())


async def request_step_up_auth(
    reason: str,
    allow_os_fallback: bool = True,
) -> tuple[VerificationOutcome, HelloStatus]:
    """Perform Tier 3 fresh verification via Windows Hello or CredUI fallback.

    Never caches authentication across calls.
    """
    status = await check_hello_status()
    if status.owner_enrolled and status.readiness == HelloReadinessState.ENROLLED_AND_AVAILABLE:
        try:
            res = await UserConsentVerifier.request_verification_async(reason)
            outcome = map_verification_result(res)
            if outcome != VerificationOutcome.DEVICE_UNAVAILABLE:
                return outcome, status
        except Exception:
            if not allow_os_fallback:
                return VerificationOutcome.FAILED, status

    if not allow_os_fallback:
        return VerificationOutcome.DEVICE_UNAVAILABLE, status

    # Fallback to Windows CredUI prompt + OS LogonUser verification (never auto-trusts input).
    token = None
    try:
        current_user = win32api.GetUserName()
        user, password, _save = win32cred.CredUIPromptForCredentials(
            TargetName="A-Rei-Owner-StepUp",
            Flags=(
                win32cred.CREDUI_FLAGS_DO_NOT_PERSIST
                | win32cred.CREDUI_FLAGS_GENERIC_CREDENTIALS
                | win32cred.CREDUI_FLAGS_KEEP_USERNAME
            ),
            UserName=current_user,
            MessageText=reason,
            CaptionText="A-Rei Step-Up Authentication",
        )
        domain, _, account = user.partition("\\")
        if not account:
            account, domain = domain, "."
        token = win32security.LogonUser(
            account,
            domain,
            password,
            win32con.LOGON32_LOGON_INTERACTIVE,
            win32con.LOGON32_PROVIDER_DEFAULT,
        )
        # Verify the authenticated Windows logon token belongs to the actual Core Owner SID.
        logon_sid, _attrs = win32security.GetTokenInformation(token, win32security.TokenUser)
        owner_sid = get_current_owner_sid()
        if (
            win32security.ConvertSidToStringSid(logon_sid)
            != win32security.ConvertSidToStringSid(owner_sid)
        ):
            return VerificationOutcome.FAILED, status
        return VerificationOutcome.VERIFIED_OS_FALLBACK, status
    except Exception as exc:
        # ERROR_CANCELLED = 1223
        win_err = getattr(exc, "winerror", None)
        if win_err == 1223:
            return VerificationOutcome.CANCELED, status
        return VerificationOutcome.FAILED, status
    finally:
        if token is not None:
            try:
                win32api.CloseHandle(token)
            except Exception:
                pass
