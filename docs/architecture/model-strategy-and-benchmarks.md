# A-Rei — Model Strategy, RAM Governor & Hardware Benchmarking

> **Document Status:** **CONFIRMED BY OWNER (18 December 2026)** — Covers Decisions **D-08A through D-08E**  
> **Last Updated:** 18 December 2026  
> **Hardware Envelope:** Windows 11 · 16 GB RAM · Intel Integrated Graphics (no CUDA) · 512 GB Storage · 19–20 GB Initial Windows Install Target · ₹0/month Initial Budget  
> **Benchmark Disclaimer:** All RAM, latency, and storage allocations are engineering targets requiring real-hardware Phase 0 validation—never guaranteed claims.

---

## 1. D-08A — Local LLM Strategy (**CONFIRMED**)

* **Baseline Target:** **3B–4B quantized (`Q4_K_M`)** local model as the initial default target (~2.0–2.8 GB disk target).
* **Multi-Size Flexibility:** A-Rei's architecture must **not** permanently lock to a single model size. Both smaller (**1.5B**) and larger (**7B–8B**) quantized models will be evaluated via real hardware benchmarks and supported as swappable/on-demand profiles where hardware headroom permits.

---

## 2. D-08B — Speech & Vision Strategy (**CONFIRMED**)

### Speech Stack
* **Components:** Local **`openWakeWord`** (wake-word detection) + **`faster-whisper` (`base`/`small` int8 CPU)** + **`Piper` TTS** (ONNX).
* **Mandatory Controls:**
  * Wake-word detection executes strictly locally.
  * Explicit microphone permissions, visible always-clear listening indicator, and instant hardware/software mute control.
  * Speech worker processes/lifecycle must be **independently manageable** (start, stop, disable, update independently of Core).

### Vision Stack
* **OCR-First Architecture:** Lightweight local OCR and document extraction (`RapidOCR`/`Tesseract` + PDF parser) handles routine text/screen reading without loading heavy VLM weights.
* **On-Demand Multimodal:** Local VLM (e.g., compact quantized 2B–4B) or authorized cloud vision runs **on demand** only.
* **Privacy Enforcement:** Any cloud image/screen processing must strictly obey **D-06** (`LOCAL_ONLY`, `incognito_tainted`, secret/redaction controls).
* **Independent Lifecycle:** Vision workers must be **independently manageable**.

---

## 3. D-08C — RAM Governor & Resource Protection (**CONFIRMED**)

* **Core Mechanisms:** Dynamic free-RAM guards, idle model auto-unload TTL, and mutual exclusion under memory pressure (never hold heavy LLM + STT + VLM + browser workers concurrently when free RAM is tight).
* **Mandatory Invariants:**
  1. **Critical Process Priority:** Always protect **`areid` Core**, **Windows Desktop UI**, and **Emergency Stop** responsiveness above all inference/automation workers.
  2. **Safe Cancellation Before Unload:** Workers receive cooperative safe-cancellation signals before unloading/termination so files and state never corrupt.
  3. **Actual OS Memory Monitoring:** Track real process RSS/working-set and live free system RAM rather than relying solely on static estimated model sizes.
  4. **Configurability & Recovery:** Support owner-configurable thresholds, unload timeouts, and graceful recovery/reload after memory pressure subsides.
* **Phase 0 Calibrated Admission Formula & Provisional Thresholds:**
  * **Admission Formula:** `Required Available RAM >= Measured Peak Model RSS + Critical Free-RAM Reserve + Configurable Core/UI/Runtime Headroom`.
  * **7B–8B Models (`7.20 GiB` measured RSS):** **Disabled by default** on the 16 GB laptop (manual override would require `~9.20 GiB` available RAM under `1.50 GiB` critical reserve + `0.50 GiB` Core/UI headroom).
  * **3B Baseline (`3.21–3.28 GiB` measured CPU RSS):** Provisional **`~5.30 GiB`** available RAM (`~4.80 GiB` once Core/UI are already resident). Must reject unsafe loads when heavy background apps drop free RAM below threshold (e.g., `1.95–4.23 GiB` observed), offering cloud/1.5B fallback (`~3.65 GiB` admission) or closing apps instead of swapping.
  * *All thresholds remain provisional and configurable until validated under realistic workloads in Phases 1 & 3.*

---

## 4. D-08D — Cloud Providers & Routing Policy (**CONFIRMED**)

* **Initial Cloud Priorities:**
  1. **Google Gemini API** (official developer API / free tier + multimodal).
  2. **Generic OpenAI-Compatible Adapter** (covering OpenAI, DeepSeek, Groq/OpenRouter free tiers, or external Ollama through one unified adapter).
* **Extensible Gateway:** Architecture remains cleanly extensible for **Anthropic Claude, Kimi, DeepSeek**, and additional providers via API-key and official OAuth flows.
* **Mandatory Guardrails:**
  * Verify provider pricing, quotas, and API availability at implementation time—never assume consumer subscriptions include API access.
  * Never expose API keys to plugins or frontend UI processes (keys stay isolated in Windows Credential Manager/DPAPI and are injected only by the Model Gateway).
  * Enforce `LOCAL_ONLY`, cloud-sharing rules, and system-wide `Incognito` blocks inside the Model Gateway.
  * Record per-provider token/request usage and display cost, quota, and free-tier data-logging warnings clearly.

---

## 5. D-08E — Mandatory Phase 0 Real-Hardware Benchmark Gate (**CONFIRMED**)

Before finalizing exact model weights, inference backends (CPU `AVX2` vs Intel iGPU `Vulkan`/`OpenVINO`), or any performance/footprint claims, A-Rei must pass real-hardware benchmarking on the target Windows 11 laptop measuring:

1. **CPU & Real RAM Consumption:** Idle OS + daily apps baseline, peak RSS under active inference, and RAM Governor margin verification.
2. **Inference Latency:** Time-to-First-Token (TTFT) and sustained tokens/sec across candidate 1.5B, 3B–4B, and 7B–8B models (`2048`/`4096` context).
3. **Model Output Quality:** Practical accuracy on routing, summarization, tool-plan formatting, and local fallback tasks.
4. **Speech Recognition & Synthesis:** `openWakeWord` false-wake/CPU load, `faster-whisper` (`base` vs `small`) latency, and `Piper` synthesis speed.
5. **Vision Performance:** Local OCR speed/accuracy and on-demand VLM feasibility.
6. **Thermal Behavior:** Sustained CPU/iGPU temperature and throttling check under multi-minute local workloads.
7. **Concurrent Workloads:** Combined Core + Tauri UI + Local LLM + Speech/Browser automation stress behavior inside 16 GB RAM, plus clean-install disk size validation against the **19–20 GB target**.
