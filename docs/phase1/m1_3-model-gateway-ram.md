# A-Rei — Phase 1 Milestone M1.3: Real-RSS RAM Governor, `llama-server` & Model Gateway

> **Status:** **M1.3 COMPLETE (PENDING FINAL VERIFICATION RUN)**  
> **Date:** 22 December 2026  
> **Scope:** Strictly `M1.3` (`core/src/arei_core/models/`): Real-RSS RAM Governor, embedded `llama-server` lifecycle management, Google Gemini & OpenAI-compatible adapters, `LOCAL_ONLY` / Incognito hard blocks, secret isolation, and PEP `ExecutionTicket` integration.

---

## 1. RAM Governor & Phase 0 Admission Formula (`ram_governor.py`)

* Enforces `Required Available RAM >= Measured Peak Model RSS + Critical Free-RAM Reserve + Configurable Core/UI/Runtime Headroom` via a **fresh `psutil.virtual_memory()` check immediately before every model load**:
  * `qwen2.5-7b-q4_k_m` (`7.20 GiB` RSS): **Disabled by default** (`DENIED_7B_DISABLED_BY_DEFAULT`) on 16 GB hosts; manual override still enforces `~9.20 GiB` admission.
  * `qwen2.5-3b-q4_k_m` (`3.28 GiB` RSS): Default baseline requiring provisional **`5.28 GiB`** available RAM (`1.50 GiB` critical reserve + `0.50 GiB` Core/UI headroom).
  * `qwen2.5-1.5b-q4_k_m` (`1.64 GiB` RSS): Fallback lightweight requiring provisional **`3.64 GiB`** available RAM.
* Tracks live worker OS RSS (`psutil.Process(pid).memory_info().rss`), triggers cooperative cancellation and unloading under memory pressure (`< 1.50 GiB` available or `>= 92%` RAM used) or idle TTL (`300 s` default).

---

## 2. `llama-server` Lifecycle & Model Gateway (`llama_runtime.py`, `providers.py`, `gateway.py`)

* **Local Runtime (`LlamaServerManager`):** Spawns `.phase0-cache\llama\bin-cpu\llama-server.exe` (with optional `bin-vulkan` config toggle) strictly on `127.0.0.1` ephemeral loopback port with `--no-webui` and an ephemeral per-launch key passed via `--api-key-file` (never CLI args or UI state).
* **Privacy Hard-Blocks (`D-06C`):** `PrivacyMode.LOCAL_ONLY` and `incognito=True` deterministically raise `CloudBlockedError` **before** adapter lookup or HTTP client instantiation (`0` outbound HTTP requests). Auto-fallback never crosses from `LOCAL_ONLY` or `Incognito` to cloud.
* **Transport-Edge Key Injection (`GeminiAdapter`, `OpenAICompatibleAdapter`):** Reads API keys strictly from Windows Credential Manager (`CredentialVault`), registers keys into `SecretRedactor`, scrubs all messages before dispatch and errors before surfacing, logs token usage/estimated cost, and attaches Gemini Free Tier data-privacy notices unless `paid_tier_declared=True`.
* **PEP Enforcement:** Both local and cloud dispatches mint and consume single-use `ExecutionTicket`s (`chat.local` / `chat.cloud`).
