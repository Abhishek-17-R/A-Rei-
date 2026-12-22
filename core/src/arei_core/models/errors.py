"""Typed errors for M1.3 RAM Governor, local llama-server runtime, and Model Gateway."""
from __future__ import annotations


class ModelGatewayError(Exception):
    """Base error for model execution, admission, and routing."""


class RamAdmissionDeniedError(ModelGatewayError):
    """Raised deterministically when fresh OS available RAM or 7B policy blocks a model load."""

    def __init__(
        self,
        message: str,
        *,
        model_id: str,
        reason_code: str,
        required_gib: float,
        available_gib: float,
        guidance: str,
    ) -> None:
        super().__init__(message)
        self.model_id = model_id
        self.reason_code = reason_code
        self.required_gib = required_gib
        self.available_gib = available_gib
        self.guidance = guidance


class CloudBlockedError(ModelGatewayError):
    """Raised when LOCAL_ONLY or Incognito policy hard-blocks outbound cloud inference."""


class ProviderAuthError(ModelGatewayError):
    """Raised when a cloud provider API key is missing or rejected."""


class ProviderTransportError(ModelGatewayError):
    """Raised on HTTP timeout, network error, or malformed provider response."""
