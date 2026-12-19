# A-Rei

**Built from zero. Built to rule.**

> **Current Stage:** **Phase 0 — Baseline & Hardware Benchmarks** (Strict Planning & Validation Gate)  
> **Master Blueprint:** [docs/architecture/a-rei-architecture-blueprint.md](docs/architecture/a-rei-architecture-blueprint.md)

## Status & Boundaries

All core architectural decisions (**D-00 through D-10**) are confirmed. A-Rei is currently executing **Phase 0** to empirically validate:
- Real-hardware CPU/RAM/latency/thermals on the target Windows 11 laptop (`16 GB RAM`, Intel integrated graphics).
- CPU-only Python 3.12 dependency compatibility (`SQLCipher`, `FTS5`, `sqlite-vec`, speech, OCR).
- Embedded `llama.cpp` inference performance across candidate `1.5B`, `3B–4B`, and `7B–8B` quantized models.
- Speech (`openWakeWord`, `faster-whisper`, `Piper`) and OCR/Vision feasibility.
- Packaging footprint against the **19–20 GB** initial Windows installation engineering constraint.
- Platform prerequisites (`Ctrl + Alt + F12` hotkey check, Windows Hello availability, Tailscale/cloud tier verification).

**No Phase 1 application code, Core daemon, or UI is implemented until all Phase 0 acceptance gates pass and the Owner explicitly authorizes Phase 1.**

## Repository Structure (Phase 0)

- `docs/architecture/` — Confirmed architecture specifications (`D-00` through `D-10`).
- `docs/phase0/` — Phase 0 validation protocols and measured benchmark report.
- `benchmarks/phase0/` — Reproducible Phase 0 benchmark scripts and isolated dependency lockfiles.
