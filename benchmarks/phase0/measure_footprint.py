"""Phase 0 Packaging & Footprint Audit (V-04 & D-10D).

Measures actual installed sizes of Phase 0 runtime, libraries, models, and cache
components, and checks uv.lock / pip list for any forbidden CUDA/GPU bloat.
"""
import json
import subprocess
import sys
from pathlib import Path


def dir_size_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def to_mb(b: int) -> float:
    return round(b / (1024 * 1024), 2)


def to_gb(b: int) -> float:
    return round(b / (1024**3), 3)


def main():
    venv_dir = Path(r"C:\Projects\A-Rei\benchmarks\phase0\.venv")
    cache_dir = Path(r"C:\Projects\A-Rei\.phase0-cache")
    llama_dir = cache_dir / "llama"
    speech_dir = cache_dir / "speech"
    vision_dir = cache_dir / "vision"

    # Check installed pip packages for CUDA / torch / nvidia bloat
    pip_out = subprocess.check_output(
        [str(venv_dir / "Scripts" / "python.exe"), "-m", "pip", "list", "--format=json"],
        text=True,
    )
    pkgs = json.loads(pip_out)
    forbidden_hits = [
        p["name"]
        for p in pkgs
        if any(tok in p["name"].lower() for tok in ("nvidia", "cuda", "triton", "torch"))
    ]

    # Measure llama.cpp components
    llama_cpu_bin = dir_size_bytes(llama_dir / "bin-cpu")
    llama_vk_bin = dir_size_bytes(llama_dir / "bin-vulkan")
    llama_15b = dir_size_bytes(llama_dir / "qwen2.5-1.5b-instruct-q4_k_m.gguf")
    llama_3b = dir_size_bytes(llama_dir / "qwen2.5-3b-instruct-q4_k_m.gguf")

    # Measure speech components
    piper_files = sum(
        p.stat().st_size for p in speech_dir.glob("en_US-lessac-medium*") if p.is_file()
    )
    whisper_dir = dir_size_bytes(speech_dir / "whisper")

    # Measure rapidocr models inside site-packages if present
    rapidocr_models = dir_size_bytes(venv_dir / "Lib" / "site-packages" / "rapidocr_onnxruntime")
    oww_models = dir_size_bytes(venv_dir / "Lib" / "site-packages" / "openwakeword")
    venv_total = dir_size_bytes(venv_dir)

    report = {
        "installed_package_count": len(pkgs),
        "forbidden_gpu_cuda_packages": forbidden_hits,
        "measured_sizes_mb": {
            "python312_phase0_venv_total_mb": to_mb(venv_total),
            "rapidocr_pkg_and_models_mb": to_mb(rapidocr_models),
            "openwakeword_pkg_and_models_mb": to_mb(oww_models),
            "llama_cpp_cpu_extracted_mb": to_mb(llama_cpu_bin),
            "llama_cpp_vulkan_extracted_mb": to_mb(llama_vk_bin),
            "model_qwen25_1_5b_q4km_mb": to_mb(llama_15b),
            "model_qwen25_3b_q4km_mb": to_mb(llama_3b),
            "piper_voice_lessac_medium_mb": to_mb(piper_files),
            "faster_whisper_cached_models_mb": to_mb(whisper_dir),
        },
        "measured_sizes_gb": {
            "python312_phase0_venv_gb": to_gb(venv_total),
            "llama_cpp_cpu_plus_3b_gb": to_gb(llama_cpu_bin + llama_3b),
            "speech_piper_plus_whisper_gb": to_gb(piper_files + whisper_dir),
            "total_measured_phase0_stack_gb": to_gb(venv_total + llama_cpu_bin + llama_3b + piper_files + whisper_dir),
        },
    }

    out_file = Path(r"C:\Projects\A-Rei\docs\phase0\footprint_audit.json")
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"\nSaved footprint audit to {out_file}")


if __name__ == "__main__":
    main()
