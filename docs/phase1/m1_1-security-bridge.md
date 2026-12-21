# A-Rei — Phase 1 Milestone M1.1: Windows Security Bridge & Named Pipe-to-ASGI Transport

> **Status:** **M1.1 IMPLEMENTATION & SECURITY VALIDATION COMPLETE**  
> **Date:** 21 December 2026  
> **Scope:** Strictly `M1.1` only (zero `M1.2` PEP, `R1–R4` classifier, audit chain, recovery ceremony, or Phase 2–6 code).

---

## 1. Implemented Components (`core/src/arei_core/windows_bridge/`)

| Module | Responsibility | Key Windows Primitives Used |
| :--- | :--- | :--- |
| `errors.py` | Typed security exceptions (`BridgeSecurityError`, `VaultError`, `ClientIdentityError`, `PipeAuthError`, `ReplayDetectedError`, `SessionExpiredError`, `MalformedFrameError`) | — |
| `dpapi.py` | `CurrentUser` DPAPI encryption/decryption (`CRYPTPROTECT_UI_FORBIDDEN`) and best-effort `bytearray` zeroization | `win32crypt.CryptProtectData` / `CryptUnprotectData`, `ctypes.memset` |
| `vault.py` | `CredentialVault` CRUD (`A-Rei:` prefix, `CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE`, strict validated URL-safe base64 blob decoding raising `VaultError` on corruption, `960`-byte raw secret ceiling) | `win32cred.CredWrite` / `CredRead` / `CredDelete` / `CredEnumerate` |
| `hello.py` | Tier 3 readiness & step-up auth wrapper explicitly separating API availability, owner enrollment, and live verification + `CredUI` + `LogonUser` fallback with post-logon `TokenUser` Owner-SID verification (`GetTokenInformation`) | `Windows.Security.Credentials.UI.UserConsentVerifier`, `win32cred.CredUIPromptForCredentials`, `win32security.LogonUser`, `GetTokenInformation` |
| `hotkeys.py` | Win32 global hotkey registration conflict probe (`Ctrl+Alt+F12`, `Ctrl+Alt+F11`) loaded with `use_last_error=True` to capture exact Win32 error codes (e.g., `1409`) | `user32.RegisterHotKey` / `UnregisterHotKey` |
| `pipe_security.py` | Local Owner-SID DACL Named Pipe creation (`\\.\pipe\arei-core-<sid>`), `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, kernel PID/SID/exe verification | `win32security`, `ntsecuritycon.FILE_ALL_ACCESS`, `win32pipe.CreateNamedPipe`, `kernel32.GetNamedPipeClientProcessId`, `QueryFullProcessImageNameW` |
| `pipe_auth.py` | Length-prefixed JSON framing (`MAX_FRAME_BYTES = 1 MiB`), `ERROR_OPERATION_ABORTED` (`995`) read cancellation handling, mutual challenge-response (`arei-pipe-v1`), monotonic `seq` + `nonce` + clock-skew replay guard, session TTL/idle expiry, per-request & response `HMAC-SHA256` | `hmac`, `hashlib`, `secrets`, `win32file.ReadFile` / `WriteFile` |
| `asgi_pipe.py` | `NamedPipeASGIServer` (dedicated asyncio loop thread, bounded `handshake_timeout_s` via `CancelIoEx`, dead worker-thread pruning, `raw_path`/`query_string` ASCII percent-encoding, sanitized error logging, `FlushFileBuffers` before disconnect) & `NamedPipeASGITransportClient` | `asyncio`, `win32pipe.ConnectNamedPipe` / `DisconnectNamedPipe`, `kernel32.CancelIoEx` |
| `bridge_probe_app.py` | Minimal `M1.1` FastAPI probe (`/v1/bridge/health`, `/v1/bridge/session`, `/v1/bridge/echo`) validating authenticated ASGI scope extensions | `fastapi`, `pydantic` |

---

## 2. Protocol & Security Flow (`arei-pipe-v1`)

1. **Kernel-Level Pipe Boundary:** `create_secure_named_pipe` restricts access strictly to the current Windows Owner SID via explicit `DACL` (`FILE_ALL_ACCESS` for Owner SID only; zero `Everyone`/`Users` ACEs), blocks network SMB access (`PIPE_REJECT_REMOTE_CLIENTS`), and claims `FILE_FLAG_FIRST_PIPE_INSTANCE` on startup.
2. **Process Identity Check:** Immediately on `ConnectNamedPipe`, `verify_pipe_client_identity` queries `GetNamedPipeClientProcessId`, verifies client process Owner SID matches Core's Owner SID, and checks `QueryFullProcessImageNameW` against an optional executable allowlist.
3. **Mutual Challenge-Response:**
   * Server sends `challenge` (`server_nonce`, `server_pid`).
   * Client sends `auth_proof` (`client_nonce`, `HMAC-SHA256(bootstrap_secret, ... | client_pid)`). Server validates using kernel-reported `client_pid`.
   * Server mints `PipeSession` (`session_id`, derived `session_key`, `expires_at`, `idle_timeout_s`) and sends `auth_ok` with `server_proof`; client verifies `server_proof` before issuing requests.
4. **Per-Request ASGI Authorization & Replay Defense:** Each request frame carries `session_id`, monotonic `seq > last_seq`, unique `nonce` (tracked in sliding window), `timestamp_ms` (bounded by `±30,000 ms`), and `HMAC-SHA256(session_key, ...)` over canonicalized method, path, headers, and base64 body. Verified requests execute directly inside FastAPI (`scope["extensions"]["arei_bridge"]`), and responses are `HMAC-SHA256` signed.

---

## 3. Security Assumptions, Limitations & Failure Handling

### Assumptions
* The Windows 11 kernel, DPAPI, Credential Manager, and `UserConsentVerifier` are intact and uncompromised.
* `bootstrap_secret` is provisioned via secure launch/OS vault between Core and the trusted desktop host (not exposed to untrusted processes).

### Honest Limitations
1. **Same-User Compromise Boundary:** Any malicious process running under the **same Windows Owner account** (when `allowed_executable_paths` is not restricted to a signed/verified UI binary) shares Owner SID and DPAPI user scope; executable allowlisting raises the bar for casual scripts, while full Owner-account malware remains outside local user-boundary defense.
2. **Interactive Biometric/Password Modal Not Auto-Clicked in CI:** `hello.py` was tested live for `UserConsentVerifier.check_availability_async()` (`Available`), while `request_step_up_auth()` verification/wrong-password/cancellation branches were validated with mocked WinRT/CredUI/LogonUser calls. Live interactive Windows Hello biometric confirmation will be exercised manually during `M1.5` desktop integration.
3. **Credential Manager Size Ceiling (`960` Raw Bytes):** Because `pywin32` encodes `CredentialBlob` as UTF-16LE and binary secrets use URL-safe base64, `CredentialVault` enforces a `960`-byte raw secret ceiling (sufficient for API keys, tokens, and wrapped `DEK`s; larger blobs must use DPAPI-encrypted files).
4. **Python Venv Stub Resolution:** On Windows Python virtual environments, `venv\Scripts\python.exe` spawns `sys._base_executable` at the OS kernel level, so `QueryFullProcessImageNameW` observes the real underlying executable path (`_base_executable`).

### Failure Handling & Deferred Follow-Ups
* All security, identity, replay, expiry, timeout, and malformed-frame violations fail closed, return a structured `{"type": "error", "error_code": ..., "detail": ...}` frame (drained via `FlushFileBuffers` before `DisconnectNamedPipe`), and immediately terminate the offending connection without destabilizing the server for valid clients. Unexpected internal ASGI errors return `InternalBridgeError` without exposing raw exception strings or secrets.
* **Deferred Follow-Ups (Explicitly Out of `M1.1` Hardening Scope):**
  * Shared Core-wide session-revocation registry (`M1.2` / `M1.4` policy & Emergency Stop cancellation).
  * Production `allowed_executable_paths` allowlist enforcement on `NamedPipeASGIServer` (`M1.5` signed Tauri desktop host integration).

---

## 4. Consolidated Verification Results (`M1.1`)

* **Command:** `.\core\.venv\Scripts\python.exe -m pytest -v tests\test_m1_0_scaffold.py tests\test_m1_1_windows_bridge.py tests\test_m1_1_named_pipe_asgi.py`
* **Result:** **`22 passed in 2.74s`** (5 `M1.0` scaffold tests + 7 Windows Security Bridge tests + 10 Named Pipe-to-ASGI security tests).
* **Pip Integrity:** `pip check` clean (`No broken requirements found.`); zero CUDA/torch dependencies added (`core/pyproject.toml` and `core/requirements-phase1.lock.txt` unchanged).
