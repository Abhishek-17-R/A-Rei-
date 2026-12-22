"""Cryptographic Key Hierarchy (MRK -> KEK_recovery -> ORK -> DEK_audit & K_audit_ckpt)."""
from __future__ import annotations

import base64
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from arei_core.windows_bridge import CredentialVault, protect_bytes, unprotect_bytes, zero_bytearray

from .errors import KeyHierarchyError

_ORK_DPAPI_ENTROPY = b"arei-ork-dpapi-wrap-v1"
_VAULT_ORK_KEY = "ork-dpapi"
_RECOVERY_BLOB_AAD = b"arei-ork-recovery-envelope-v1"
_DEK_AUDIT_AAD = b"arei-dek-audit-wrap-v1"


def _derive_key(ikm: bytes, salt: bytes | None, info: bytes, length: int = 32) -> bytearray:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info)
    return bytearray(hkdf.derive(ikm))


@dataclass(frozen=True)
class KeyManifestPaths:
    recovery_envelope_path: Path
    wrapped_dek_manifest_path: Path


class KeyHierarchyManager:
    """Manages ORK, wrapped DEK_audit, and DPAPI/recovery wrapping without persisting raw MRK."""

    def __init__(
        self,
        *,
        data_dir: Path,
        vault: CredentialVault | None = None,
    ) -> None:
        self._data_dir = Path(data_dir)
        self._data_dir.mkdir(parents=True, exist_ok=True)
        self._vault = vault or CredentialVault(prefix="A-Rei:")
        self._paths = KeyManifestPaths(
            recovery_envelope_path=self._data_dir / "recovery_wrapped_ork.json",
            wrapped_dek_manifest_path=self._data_dir / "keys_manifest.json",
        )
        self._ork: bytearray | None = None
        self._dek_audit: bytearray | None = None
        self._audit_ckpt_key: bytearray | None = None

    @property
    def is_initialized(self) -> bool:
        return (
            self._paths.wrapped_dek_manifest_path.exists()
            and self._paths.recovery_envelope_path.exists()
        )

    @property
    def has_active_keys(self) -> bool:
        return self._ork is not None and self._dek_audit is not None and self._audit_ckpt_key is not None

    def get_dek_audit_hex(self) -> str:
        if self._dek_audit is None:
            raise KeyHierarchyError("DEK_audit is not unlocked.")
        return bytes(self._dek_audit).hex()

    def get_audit_checkpoint_key(self) -> bytes:
        if self._audit_ckpt_key is None:
            raise KeyHierarchyError("Audit checkpoint key is not unlocked.")
        return bytes(self._audit_ckpt_key)

    def _derive_from_ork(self, ork: bytearray) -> None:
        if not self._paths.wrapped_dek_manifest_path.exists():
            raise KeyHierarchyError("Wrapped DEK manifest is missing.")
        manifest = json.loads(self._paths.wrapped_dek_manifest_path.read_text(encoding="utf-8"))
        kek_audit = _derive_key(bytes(ork), salt=None, info=b"arei-kek-audit-v1")
        try:
            nonce = base64.b64decode(manifest["dek_audit_nonce_b64"])
            ct = base64.b64decode(manifest["dek_audit_ct_b64"])
            dek = bytearray(AESGCM(bytes(kek_audit)).decrypt(nonce, ct, _DEK_AUDIT_AAD))
        except Exception as exc:
            raise KeyHierarchyError("Failed to unwrap DEK_audit using ORK.") from exc
        finally:
            zero_bytearray(kek_audit)

        ckpt_key = _derive_key(bytes(ork), salt=None, info=b"arei-audit-checkpoint-hmac-v1")
        self.lock_memory()
        self._ork = bytearray(ork)
        self._dek_audit = dek
        self._audit_ckpt_key = ckpt_key

    def initialize_with_recovery_key(self, mrk_bytes: bytes | bytearray) -> None:
        """Mint fresh ORK and DEK_audit, wrap ORK under both DPAPI and KEK_recovery."""
        if len(mrk_bytes) != 32:
            raise KeyHierarchyError("Master Recovery Key must be 256 bits (32 bytes).")
        if self.is_initialized:
            raise KeyHierarchyError("Key hierarchy is already initialized.")

        ork = bytearray(secrets.token_bytes(32))
        dek_audit = bytearray(secrets.token_bytes(32))
        salt = os.urandom(16)
        kek_recovery = _derive_key(bytes(mrk_bytes), salt=salt, info=b"arei-kek-recovery-v1")
        kek_audit = _derive_key(bytes(ork), salt=None, info=b"arei-kek-audit-v1")
        try:
            rec_nonce = os.urandom(12)
            rec_ct = AESGCM(bytes(kek_recovery)).encrypt(rec_nonce, bytes(ork), _RECOVERY_BLOB_AAD)
            rec_doc = {
                "version": 1,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
                "nonce_b64": base64.b64encode(rec_nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(rec_ct).decode("ascii"),
            }
            self._paths.recovery_envelope_path.write_text(
                json.dumps(rec_doc, indent=2), encoding="utf-8"
            )

            dek_nonce = os.urandom(12)
            dek_ct = AESGCM(bytes(kek_audit)).encrypt(dek_nonce, bytes(dek_audit), _DEK_AUDIT_AAD)
            manifest_doc = {
                "version": 1,
                "dek_audit_nonce_b64": base64.b64encode(dek_nonce).decode("ascii"),
                "dek_audit_ct_b64": base64.b64encode(dek_ct).decode("ascii"),
            }
            self._paths.wrapped_dek_manifest_path.write_text(
                json.dumps(manifest_doc, indent=2), encoding="utf-8"
            )

            dpapi_ork = protect_bytes(bytes(ork), entropy=_ORK_DPAPI_ENTROPY)
            self._vault.set_secret(_VAULT_ORK_KEY, dpapi_ork)
            self._derive_from_ork(ork)
        finally:
            zero_bytearray(ork)
            zero_bytearray(dek_audit)
            zero_bytearray(kek_recovery)
            zero_bytearray(kek_audit)

    def unlock_with_dpapi(self) -> None:
        """Normal startup unlock using OS DPAPI-protected ORK in Credential Manager."""
        if not self.is_initialized:
            raise KeyHierarchyError("Key hierarchy is not initialized.")
        dpapi_blob = self._vault.get_secret(_VAULT_ORK_KEY)
        if not dpapi_blob:
            raise KeyHierarchyError("DPAPI-wrapped ORK missing from Credential Manager; recovery required.")
        ork = bytearray(unprotect_bytes(dpapi_blob, entropy=_ORK_DPAPI_ENTROPY))
        try:
            self._derive_from_ork(ork)
        finally:
            zero_bytearray(ork)

    def dry_run_unwrap_with_recovery_key(self, mrk_bytes: bytes | bytearray) -> bool:
        """Verify KEK_recovery -> ORK unwrap works cleanly without mutating vault state."""
        if len(mrk_bytes) != 32:
            return False
        if not self._paths.recovery_envelope_path.exists():
            return False
        doc = json.loads(self._paths.recovery_envelope_path.read_text(encoding="utf-8"))
        salt = base64.b64decode(doc["salt_b64"])
        nonce = base64.b64decode(doc["nonce_b64"])
        ct = base64.b64decode(doc["ciphertext_b64"])
        kek_recovery = _derive_key(bytes(mrk_bytes), salt=salt, info=b"arei-kek-recovery-v1")
        unwrapped_ork: bytearray | None = None
        try:
            unwrapped_ork = bytearray(AESGCM(bytes(kek_recovery)).decrypt(nonce, ct, _RECOVERY_BLOB_AAD))
            if self._ork is not None:
                return unwrapped_ork == self._ork
            return len(unwrapped_ork) == 32
        except Exception:
            return False
        finally:
            zero_bytearray(kek_recovery)
            if unwrapped_ork is not None:
                zero_bytearray(unwrapped_ork)

    def recover_with_mrk(self, mrk_bytes: bytes | bytearray) -> None:
        """Unwrap ORK with MRK, re-wrap ORK under fresh DPAPI in Credential Manager, and unlock DEKs."""
        if len(mrk_bytes) != 32 or not self._paths.recovery_envelope_path.exists():
            raise KeyHierarchyError("Invalid recovery key or recovery envelope missing.")
        doc = json.loads(self._paths.recovery_envelope_path.read_text(encoding="utf-8"))
        salt = base64.b64decode(doc["salt_b64"])
        nonce = base64.b64decode(doc["nonce_b64"])
        ct = base64.b64decode(doc["ciphertext_b64"])
        kek_recovery = _derive_key(bytes(mrk_bytes), salt=salt, info=b"arei-kek-recovery-v1")
        ork: bytearray | None = None
        try:
            ork = bytearray(AESGCM(bytes(kek_recovery)).decrypt(nonce, ct, _RECOVERY_BLOB_AAD))
            self._derive_from_ork(ork)
            dpapi_ork = protect_bytes(bytes(ork), entropy=_ORK_DPAPI_ENTROPY)
            self._vault.set_secret(_VAULT_ORK_KEY, dpapi_ork)
        except KeyHierarchyError:
            raise
        except Exception as exc:
            raise KeyHierarchyError("Offline Master Recovery Key failed AEAD unwrap.") from exc
        finally:
            zero_bytearray(kek_recovery)
            if ork is not None:
                zero_bytearray(ork)

    def lock_memory(self) -> None:
        """Best-effort zeroization of active keys held in RAM."""
        if self._ork is not None:
            zero_bytearray(self._ork)
            self._ork = None
        if self._dek_audit is not None:
            zero_bytearray(self._dek_audit)
            self._dek_audit = None
        if self._audit_ckpt_key is not None:
            zero_bytearray(self._audit_ckpt_key)
            self._audit_ckpt_key = None
