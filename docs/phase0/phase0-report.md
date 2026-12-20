# A-Rei — Phase 0 Completion & Hardware Validation Report

> **Date:** 19 December 2026  
> **Workspace:** `C:\Projects\A-Rei`  
> **Stage:** Phase 0 — Baseline & Hardware Benchmarks *(Strict Validation Gate — No Phase 1 Code)*  
> **Master Blueprint:** [docs/architecture/a-rei-architecture-blueprint.md](../architecture/a-rei-architecture-blueprint.md)

---

## 1. Hardware & System Inventory

* **Operating System:** Microsoft Windows 11 Home Single Language (`10.0.26300`, Build `26300`, 64-bit)
  * *Architecture Note:* Windows 11 Home lacks Hyper-V / Windows Sandbox (Pro-only), confirming D-10B's reliance on **Windows Job Objects + AppContainer / Low-Integrity tokens** rather than VM/Hyper-V sandboxing.
* **Processor:** 13th Gen Intel Core `i5-1335U` (`10` cores / `12` logical processors, `1300 MHz` nominal base clock)
* **Graphics:** Intel Iris Xe Graphics (Driver `32.0.101.7085`, `2.0 GiB` reported shared adapter memory; no dedicated GPU / CUDA)
* **Display:** `1920 × 1200` primary display
* **Memory:** `15.69 GiB` (`16,454,352 KB`) total physical RAM
  * *Real-world Multitasking Baseline:* With normal active apps open (Chrome `~2.96 GB`, `svchost` `~1.69 GB`, Memory Compression `~1.40 GB`, Antigravity `~1.11 GB`), free/available RAM measured **`1.95 GiB` to `4.23 GiB`** (`7.19 GiB` when fewer apps were active).
* **Storage (`C:\`):**
  * Pre-Phase 0: `407.08 GiB` used / `47.44 GiB` free
  * Post-Phase 0 (including `.venv` and cached 1.5B, 3B, Whisper, Piper, OCR models): `414.35 GiB` used / **`40.18 GiB` free**
* **Installed Host Toolchain:**
  * Present: `git 2.56.1`, `uv 0.12.6`, `Python 3.12.10` (plus `3.11`, `3.14`, `3.15`), `Node.js v26.11.1`, `Ollama 0.40.24` (`qwen2.5:3b` `1.9 GB` cached)
  * Missing (Required for Phase 1 Tauri v2): **`rustc`, `cargo`, `cmake`** (and MSVC C++ Build Tools if not installed)

---

## 2. Phase 0 Validation Summary (`V-01` through `V-06`)

| ID | Validation | Verdict | Summary of Measured Evidence |
| :--- | :--- | :---: | :--- |
| **V-01** | `llama.cpp` (`1.5B`, `3B`, `7B`) CPU & Vulkan iGPU benchmarks | **PASS** | `3B Q4_K_M` runs at `11.4–13.4 tok/s` (CPU) and `15.3–15.4 tok/s` (warm Vulkan iGPU). `7B` consumed `7.20 GiB` RSS and dropped system free RAM to `0.60 GiB` (`96.2%` used). |
| **V-02** | Speech (`Piper`, `faster-whisper`, `openWakeWord`), Vision/OCR & Concurrent Load | **CONDITIONAL PASS** | Speech & OCR passed after pinning `av>=11,<16`; concurrent `3B` + STT + WakeWord + OCR held `3.59 GiB` combined RSS. **Gap:** Standalone local VLM weights were not benchmarked in Phase 0; `RapidOCR` merged spacing on tight dark-mode monospace fonts. |
| **V-03** | Encrypted SQLite (`SQLCipher`), `FTS5`, `sqlite-vec` & CPU-only Python 3.12 deps | **PASS (with fixes)** | `sqlcipher3-binary` has no Windows wheel; **`sqlcipher3-wheels 0.5.7`** + `FTS5` + **`sqlite-vec v0.1.9`** + `secure_delete=1` + wrong-key rejection all passed. Zero CUDA/torch packages in `.venv` (`56` packages). |
| **V-04** | 19–20 GB Installation Constraint & Disk Measurement | **CONDITIONAL PASS** | Measured Phase 0 stack = **`3.508 GiB` (`3.77 GB`)**. Projected full `install_root/` (~10.5–13.5 GB) fits 19–20 GB, pending Phase 1/4 measurement of Tauri + Playwright Chromium. |
| **V-05** | E-Stop Hotkey Conflict & Windows Security Primitives | **PASS** | `Ctrl+Alt+F12` (`Primary`) and `Ctrl+Alt+F11` (`Fallback`) both returned **`AVAILABLE`** via Win32 `RegisterHotKey`; `DPAPI` roundtrip passed. |
| **V-06** | Windows Hello, Tailscale Free Tier & Cloud API Terms | **PASS** | Windows Hello `UserConsentVerifierAvailability = Available`. Tailscale Personal Free = `$0` (up to 6 users, unlimited personal devices; CLI not yet installed). Gemini API Free Tier logs/uses prompts for product improvement unless paid tier is used. |

---

## 3. Local LLM Benchmark Comparison (`llama.cpp b13465` & Ollama)

*Source: [docs/phase0/llm_bench.json](llm_bench.json)*

| Runtime & Model | Disk Size | Backend / Ctx | Load (s) | Peak RSS | Sys RAM After | TTFT (s) | Prompt (tok/s) | Gen (tok/s) | Quality / Notes |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `llama.cpp` `Qwen2.5-1.5B Q4_K_M` | `1,065.6 MB` | CPU `ctx=2048` | `3.47` | `1,674.4 MB` | `1.21 GiB` (`92.3%`) | `0.29–0.77` | `95.1–148.3` | `18.83–24.75` | **Failed** strict JSON risk test; `-24%` throughput drift from run 1 → 3. |
| `llama.cpp` `Qwen2.5-3B Q4_K_M` | `2,007.4 MB` | CPU `ctx=2048` | `4.95` | `3,283.8 MB` | `1.02 GiB` (`93.5%`) | `0.80–1.55` | `46.1–50.3` | `11.38–12.97` | **Correctly classified `R4`**; steady sustained throughput. |
| `llama.cpp` `Qwen2.5-3B Q4_K_M` | `2,007.4 MB` | CPU `ctx=4096` | `4.87` | `3,355.5 MB` | `1.15 GiB` (`92.7%`) | `0.75–1.67` | `42.6–56.1` | `12.39–13.36` | `+71.7 MB` RSS vs `2K` context; viable baseline. |
| `llama.cpp` `Qwen2.5-3B Q4_K_M` | `2,007.4 MB` | Vulkan iGPU `ctx=2048` | `20.74` | `2,401.8 MB` | `1.36 GiB` (`91.3%`) | `0.46–3.35` | `21.0` cold / **`91.0–97.5`** warm | `6.46` cold / **`15.32–15.40`** warm | Cold shader JIT is slow (`20.7 s`), then **~20% faster than CPU** once warm. |
| `Ollama` `qwen2.5:3b` | `~1.9 GB` | Default `ctx=2048` | `4.23` | *(daemon)* | *(daemon)* | — | `49.15` | `12.16` | Solid external local alternative. |
| `llama.cpp` `Qwen2.5-7B Q4_K_M` | `~4.36 GiB` *(cleaned)* | CPU `ctx=2048` | `23.50` | **`7,372.4 MB`** | **`0.60 GiB` (`96.2%`)** | `1.91–3.05` | `20.7–23.1` | `5.76–5.98` | **Unsuitable as default** on 16 GB multitasking; viable only on-demand with apps closed. |

### Thermal & Throttling Observation
* `MSAcpi_ThermalZoneTemperature` WMI queries returned `[]` (blocked/unavailable in OEM ACPI firmware on this laptop).
* Under consecutive sustained generation, `1.5B` dropped **~24%** (`24.75 → 18.83 tok/s`), while `3B` held steady (`11.38 → 12.97 tok/s`), confirming U-series 15W boost-to-sustained power/thermal behavior must be accounted for in long workloads.

---

## 4. Speech, Vision & Concurrent Stress Results

*Sources: [docs/phase0/speech_bench.json](speech_bench.json), [docs/phase0/vision_bench.json](vision_bench.json), [docs/phase0/concurrent_bench.json](concurrent_bench.json)*

* **Piper TTS (`en_US-lessac-medium`, `60.28 MB`):** Load `1.17–1.42 s`, synthesis `0.49–0.77 s` for `~5.5 s` audio (`RTF 0.09–0.138`), RSS delta `~191–194 MB`.
* **faster-whisper (`base.en` int8 CPU):** Load `1.86 s`, transcribe `1.25 s` (`RTF 0.225`), `+163.8 MB` RSS delta (`253.2 MB` total).
* **faster-whisper (`small.en` int8 CPU):** Load `2.69 s`, transcribe `4.17 s` (`RTF 0.753`), `+325.5 MB` RSS delta (`459.3 MB` total).
* **openWakeWord (`hey_jarvis` ONNX):** Load `0.13–0.35 s`, `2.68–7.82 ms` per 80ms frame (`3.12%–8.98%` single-core CPU duty), `+33–35 MB` RSS delta.
* **Vision / OCR:**
  * `mss` screen capture (`1920×1200`): `57.77 ms`
  * `RapidOCR` ONNX (`15.63 MB` pkg+models): `0.96 s` load, `4.55 s` per 1080p image, `+41.0 MB` RSS delta *(note: merged spaces on tight small monospace dark-mode text)*.
  * `PyMuPDF 2.3`: 5-page PDF extract + 150 DPI page render in `33.34 ms`.
* **Concurrent Stress (`3B Q4_K_M` + `openWakeWord` + `faster-whisper base.en` + `RapidOCR`):**
  * Combined AI RSS: **`3,674.8 MB` (`3.59 GiB`)** (`llama-server` `3,271.5 MB` + multimodal worker `403.3 MB`).
  * System available RAM: `7.19 GiB → 3.72 GiB` (`76.3%` total used).
  * Latencies under load: LLM `12.05 tok/s` (`11.41 s`), STT `1.30 s`, OCR `3.95 s`.

---

## 5. Database & Dependency Findings

1. **`sqlcipher3-binary` Missing on Windows PyPI:** Replaced with **`sqlcipher3-wheels 0.5.7`** (SQLite `3.51.1`, SQLCipher `4.12.0`)—also verified `apsw-sqlite3mc 3.54.1.1`. Both pass `PRAGMA secure_delete = ON`, `FTS5`, `sqlite-vec v0.1.9` extension loading + vector queries inside encrypted databases, non-plaintext file headers, and wrong-key rejection.
2. **`faster-whisper 1.2.1` + `av 19.1.0` Crash:** Uncapped `av>=11` pulled `av 19.1.0`, which broke `av.open(..., metadata_errors="ignore")`. **Fix verified:** Pin `av>=11,<16` (`av 15.1.0` installed and tested clean).
3. **`uv` IPv6 Timeout:** On this Windows network, `uv` timed out reaching `pypi.org` over IPv6 while IPv4 (`curl -4` / `pip`) succeeded. Lockfile captured cleanly in `benchmarks/phase0/requirements-phase0.lock.txt` (`56` CPU-only packages, `pip check` clean, **0 GPU/CUDA/torch packages**).
4. **API Deprecation Warnings Found Early:** `import piper` → `piper_tts`, `import fitz` → `import pymupdf`, `mss.mss()` → `mss.MSS()`.

---

## 6. Packaging & 19–20 GB Feasibility Assessment

*Source: [docs/phase0/footprint_audit.json](footprint_audit.json)*

* **Measured Phase 0 Stack (`3.508 GiB` / `3.77 GB`):**
  * Python 3.12 CPU-only `.venv` (`56` pkgs): `850.42 MB` (`0.83 GiB`)
  * `llama.cpp` CPU extracted: `69.20 MB` (`26.4 MB` zip) · Vulkan extracted: `76.75 MB` (`29.6 MB` zip)
  * `Qwen2.5-3B Q4_K_M`: `2,007.42 MB` (`1.96 GiB`) *(1.5B = `1,065.56 MB`)*
  * `Piper` voice (`en_US-lessac-medium`): `60.28 MB`
  * `faster-whisper` (`base.en` + `small.en`): `604.51 MB` *(keeping only `base.en` cuts this below ~150 MB)*
* **Projected Full `install_root/` Budget:** Adding Tauri v2 + FastAPI (~100–200 MB), Playwright Chromium (~450–600 MB), optional ~1.5–2.0 GB VLM, 1.0 GB Memory DB budget, 2.0 GB bounded cache/logs, and 2.5 GB Update Reserve projects to **~10.5–13.5 GB**, well within the **19–20 GB** engineering constraint—provided HuggingFace cache duplication (no Windows Developer Mode symlinks) is prevented during packaging.

---

## 7. Security & Technical Risks Discovered in Phase 0

1. **Tight Multitasking RAM Headroom (`1.95–4.23 GiB` free):** With Chrome + Antigravity open, even `3B Q4_K_M` (`3.21 GiB` RSS) drops system free RAM near `~1.0 GiB`. The **RAM Governor (D-08C)** must strictly enforce real free-RAM thresholds before loading models and unload idle weights aggressively.
2. **1.5B Policy/JSON Hallucination:** `Qwen2.5-1.5B` failed structured `R4` risk classification—confirming **D-01/D-03**'s rule that LLMs never determine permissions or security risk.
3. **Free-Tier Cloud Privacy Trap (Gemini Free Tier):** Verified that Gemini API free tier allows prompt review/training—Model Gateway **must** enforce `LOCAL_ONLY`/`Incognito` blocks and warn users clearly.
4. **Missing Rust/MSVC Toolchain for Tauri v2:** `rustc`/`cargo` are not installed on the laptop yet—required before Phase 1 desktop UI compilation.

---

## 8. Owner Phase 0 Acceptance & Pre-Phase 1 Clarifications

* **Overall Phase 0 Assessment:** **CONDITIONAL PASS** *(Accepted by Owner on 19 December 2026; `V-02` and `V-04` intentionally preserved as `CONDITIONAL PASS`)*
* **Approved Local Model Baseline:** **`3B Q4_K_M`** (`Qwen2.5-3B-Instruct-Q4_K_M` candidate) is approved as the baseline local-model candidate, subject to RAM Governor enforcement and continued validation. **Vulkan (`Intel Iris Xe`)** remains an **optional** acceleration backend pending stability and cold-start evaluation (`20.74 s` cold shader load observed).

### Mandatory Pre-Phase 1 Clarifications & Engineering Rules

1. **Deterministic Core PEP Authority (No LLM Policy Decisions):**
   * LLM outputs (1.5B, 3B, 7B, or cloud) must **never** independently authorize, evaluate, or downgrade action risk. The deterministic **Core Policy Enforcement Point (PEP)** remains the sole authority for `R1–R4` risk classification and permissions.
2. **Provisional Real-RAM Governor Admission Formula & Thresholds (Configurable & Validated Under Load):**
   * **Admission Formula:** Every local model load must satisfy:
     $$\text{Required Available RAM} \ge \text{Measured Peak Model RSS} + \text{Critical Free-RAM Reserve} + \text{Configurable Core/UI/Runtime Headroom}$$
   * **Provisional Reference Margin:** `critical_free_ram_reserve = 1.50 GiB` + `core_ui_runtime_headroom = 0.50 GiB` (`2.00 GiB` combined non-model safety buffer when Core/UI/runtime headroom is not already resident; `1.50 GiB` reserve once Core/UI are already running):
     * **`7B Q4_K_M` (`7.20 GiB` measured peak RSS): DISABLED BY DEFAULT** on the current 16 GB laptop. Even with an explicit owner override, formula admission requires **`~9.20 GiB` available RAM** (`7.20 + 1.50 + 0.50 GiB`), preventing silent swap exhaustion.
     * **`3B Q4_K_M` (`3.21 GiB` CPU `2K` / `3.28 GiB` CPU `4K` measured peak RSS): `~5.30 GiB` available RAM** (`3.28 + 1.50 + 0.50 GiB`, or `~4.80 GiB` once Core/UI are already running). *Operational implication:* Because active desktop workloads with Chrome + Antigravity open measured `1.95–4.23 GiB` available RAM, the Governor must **reject `3B` loads when headroom falls short**, suggest closing heavy apps or routing to cloud/`1.5B` fallback, rather than thrashing Windows pagefile.
     * **`1.5B Q4_K_M` (`1.64 GiB` measured peak RSS): `~3.65 GiB` available RAM** (`1.64 + 1.50 + 0.50 GiB`).
     * **`critical_free_ram_unload_gib = 1.50 GiB`** (or `system_ram_used_pct >= 92%`) — triggers cooperative safe cancellation and unloads idle/non-critical inference workers (`llama-server`, VLM, STT) to protect `areid`, Tauri UI, and Emergency Stop.
     * **`concurrency_mutex_floor_gib = 5.80 GiB`** — below this threshold, enforce mutual exclusion between `3B` LLM and concurrent speech/OCR/VLM/Playwright workers (`~0.40 GiB+`).
     * **`idle_unload_ttl_seconds = 300–600`** (5–10 min configurable idle auto-unload).
   * **Enforcement Rules:** The RAM Governor must deterministically reject unsafe loads before spawning workers and support cooperative safe cancellation/unloading under memory pressure.
   * *All numeric thresholds above are **provisional**, owner-configurable, and must be validated under realistic system workloads in Phases 1 & 3.*
3. **Deferred Local VLM & Open OCR Spacing Issue (`V-02` Conditional):**
   * Local VLM weight benchmarking (`2B–4B`) is explicitly **deferred to Phase 3** (and must run on-demand with local LLM unloaded first).
   * The `RapidOCR` whitespace-merging issue on small dark-mode monospace fonts (`A-REISYSTEMSTATUS`) is retained as an **open technical issue** to resolve (e.g., preprocessing/upscaling or alternative OCR engine comparison) before relying on screen OCR in Phases 3–4.
4. **19–20 GB Target as a Measured Acceptance Gate (`V-04` Conditional):**
   * The `19–20 GB` initial Windows `install_root/` limit remains a strict **measured acceptance gate** across Phases 1–6, explicitly including final compiled **Tauri v2** binaries and **Playwright Chromium** components (reporting compressed download vs actual installed footprint separately).
5. **Required Phase 1 Build Toolchain Setup (Before Tauri Development):**
   * Host currently lacks **`rustc`**, **`cargo`**, and **`cmake`**. Before Tauri v2 desktop development starts in Phase 1, the host requires:
     * **Rust toolchain (`rustup` / `rustc` / `cargo`)** (`stable-x86_64-pc-windows-msvc`).
     * **Microsoft C++ Build Tools (MSVC)** + **Windows 10/11 SDK** (and `cmake` if any native crate requires it).
     * Built-in Windows 11 **WebView2** runtime verification.
6. **Evidence, Pins & Reproducibility Preservation:**
   * All Phase 0 evidence is committed in `docs/phase0/` (`llm_bench.json`, `speech_bench.json`, `vision_bench.json`, `concurrent_bench.json`, `footprint_audit.json`, `windows_prereqs.txt`).
   * **Reproducibility Procedure:**
     1. Create Python `3.12` venv (`uv venv --python 3.12 .venv` inside `benchmarks/phase0`).
     2. Install exact pinned CPU-only dependencies via `.\.venv\Scripts\python.exe -m pip install -r requirements-phase0.lock.txt` (enforcing `sqlcipher3-wheels==0.5.7` and `av==15.1.0` / `av>=11,<16`; use IPv4 if `uv` hits IPv6 timeout).
     3. Verify `pip check` reports zero broken requirements and zero CUDA/torch packages.
     4. Run `check_windows_prereqs.ps1`, `bench_db.py`, `bench_vision.py`, `bench_speech.py`, `bench_llm.py`, `bench_concurrent.py`, and `measure_footprint.py` in sequence.

---

## 9. Gate Status — Awaiting Phase 1 Authorization

**Phase 0 is closed as `CONDITIONAL PASS`. Phase 1 implementation must NOT begin until the Owner gives explicit authorization.**
