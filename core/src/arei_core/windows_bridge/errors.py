"""Typed exceptions for the Windows Security Bridge and Named Pipe transport."""


class BridgeSecurityError(Exception):
    """Base error for Windows security bridge failures."""


class VaultError(BridgeSecurityError):
    """Raised when DPAPI or Windows Credential Manager operations fail."""


class HelloUnavailableError(BridgeSecurityError):
    """Raised when Windows Hello is unavailable or unconfigured."""


class PipeSecurityError(BridgeSecurityError):
    """Raised on pipe DACL or client identity verification failures."""


class ClientIdentityError(PipeSecurityError):
    """Raised when Named Pipe client PID, SID, or image path is rejected."""


class PipeAuthError(PipeSecurityError):
    """Raised when mutual challenge-response or per-request MAC fails."""


class ReplayDetectedError(PipeAuthError):
    """Raised when a replayed sequence number, nonce, or stale timestamp arrives."""


class SessionExpiredError(PipeAuthError):
    """Raised when an authenticated pipe session has expired or timed out."""


class MalformedFrameError(PipeSecurityError):
    """Raised on malformed, oversized, or invalid pipe protocol frames."""
