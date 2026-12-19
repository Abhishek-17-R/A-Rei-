"""Phase 0 Benchmark V-02 (Speech): Piper TTS, faster-whisper (base.en & small.en int8), openWakeWord."""
import gc
import json
import os
import subprocess
import sys
import time
import wave
from pathlib import Path

import httpx
import numpy as np
import psutil

CACHE_DIR = Path(r"C:\Projects\A-Rei\.phase0-cache\speech")
CACHE_DIR.mkdir(parents=True, exist_ok=True)
PROC = psutil.Process(os.getpid())

TEST_PHRASE = (
    "A-Rei security check complete. Owner approval is required before executing external actions."
)

PIPER_ONNX_URL = (
    "https://huggingface.co/rhasspy/piper-voices/resolve/v1.0.0/"
    "en/en_US/lessac/medium/en_US-lessac-medium.onnx"
)
PIPER_JSON_URL = PIPER_ONNX_URL + ".json"


def rss_mb() -> float:
    return round(PROC.memory_info().rss / (1024 * 1024), 1)


def sys_mem() -> dict:
    vm = psutil.virtual_memory()
    return {
        "total_gib": round(vm.total / (1024**3), 2),
        "available_gib": round(vm.available / (1024**3), 2),
        "percent_used": vm.percent,
    }


def download_if_missing(url: str, dest: Path) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    print(f"Downloading {dest.name} ...")
    with httpx.Client(follow_redirects=True, timeout=120.0) as client:
        with client.stream("GET", url) as resp:
            resp.raise_for_status()
            tmp = dest.with_suffix(dest.suffix + ".part")
            with open(tmp, "wb") as f:
                for chunk in resp.iter_bytes(chunk_size=1024 * 256):
                    f.write(chunk)
            tmp.replace(dest)
    return dest


def bench_piper(wav_path: Path) -> dict:
    print("\n--- Benchmarking Piper TTS ---")
    onnx_path = download_if_missing(PIPER_ONNX_URL, CACHE_DIR / "en_US-lessac-medium.onnx")
    json_path = download_if_missing(PIPER_JSON_URL, CACHE_DIR / "en_US-lessac-medium.onnx.json")

    rss_before = rss_mb()
    t0 = time.perf_counter()
    from piper.voice import PiperVoice

    voice = PiperVoice.load(str(onnx_path), config_path=str(json_path), use_cuda=False)
    load_s = round(time.perf_counter() - t0, 3)

    t1 = time.perf_counter()
    with wave.open(str(wav_path), "wb") as wf:
        if hasattr(voice, "synthesize_wav"):
            voice.synthesize_wav(TEST_PHRASE, wf)
        else:
            voice.synthesize(TEST_PHRASE, wf)
    synth_s = round(time.perf_counter() - t1, 3)

    with wave.open(str(wav_path), "rb") as wf:
        audio_dur_s = round(wf.getnframes() / float(wf.getframerate()), 3)

    res = {
        "model": "en_US-lessac-medium",
        "model_disk_mb": round((onnx_path.stat().st_size + json_path.stat().st_size) / (1024**2), 1),
        "load_s": load_s,
        "synth_s": synth_s,
        "audio_duration_s": audio_dur_s,
        "rtf": round(synth_s / max(audio_dur_s, 0.001), 3),
        "rss_before_mb": rss_before,
        "rss_after_mb": rss_mb(),
    }
    del voice
    gc.collect()
    print(json.dumps(res, indent=2))
    return res


def bench_faster_whisper(wav_path: Path, model_size: str) -> dict:
    print(f"\n--- Benchmarking faster-whisper ({model_size}, cpu/int8) ---")
    from faster_whisper import WhisperModel

    rss_before = rss_mb()
    t0 = time.perf_counter()
    model = WhisperModel(
        model_size,
        device="cpu",
        compute_type="int8",
        download_root=str(CACHE_DIR / "whisper"),
    )
    load_s = round(time.perf_counter() - t0, 3)

    t1 = time.perf_counter()
    segments, info = model.transcribe(str(wav_path), beam_size=1, vad_filter=False)
    text = " ".join(seg.text.strip() for seg in segments).strip()
    transcribe_s = round(time.perf_counter() - t1, 3)

    res = {
        "model": model_size,
        "compute_type": "int8",
        "load_s": load_s,
        "transcribe_s": transcribe_s,
        "audio_duration_s": round(info.duration, 3),
        "rtf": round(transcribe_s / max(info.duration, 0.001), 3),
        "rss_before_mb": rss_before,
        "rss_after_mb": rss_mb(),
        "transcript": text,
    }
    del model
    gc.collect()
    print(json.dumps(res, indent=2))
    return res


def bench_openwakeword() -> dict:
    print("\n--- Benchmarking openWakeWord ---")
    import openwakeword
    from openwakeword.model import Model

    openwakeword.utils.download_models(model_names=["hey_jarvis"])
    rss_before = rss_mb()
    t0 = time.perf_counter()
    oww = Model(wakeword_models=["hey_jarvis"], inference_framework="onnx")
    load_s = round(time.perf_counter() - t0, 3)

    # 50 frames x 80ms = 4 seconds of simulated 16kHz mono PCM
    frame = np.zeros(1280, dtype=np.int16)
    cpu_t0 = PROC.cpu_times()
    wall_t0 = time.perf_counter()
    for _ in range(50):
        _ = oww.predict(frame)
    wall_s = time.perf_counter() - wall_t0
    cpu_t1 = PROC.cpu_times()
    cpu_used_s = (cpu_t1.user - cpu_t0.user) + (cpu_t1.system - cpu_t0.system)

    res = {
        "model": "hey_jarvis (onnx)",
        "load_s": load_s,
        "50_frames_4s_audio_wall_s": round(wall_s, 4),
        "ms_per_80ms_frame": round((wall_s / 50.0) * 1000.0, 2),
        "cpu_time_for_4s_audio_s": round(cpu_used_s, 4),
        "est_single_core_duty_pct": round((cpu_used_s / 4.0) * 100.0, 2),
        "rss_before_mb": rss_before,
        "rss_after_mb": rss_mb(),
    }
    del oww
    gc.collect()
    print(json.dumps(res, indent=2))
    return res


def main():
    results = {"system_before": sys_mem()}
    wav_path = CACHE_DIR / "test_phrase.wav"
    try:
        results["piper"] = bench_piper(wav_path)
    except Exception as e:
        results["piper_error"] = f"{type(e).__name__}: {e}"
        print("Piper FAILED:", results["piper_error"])

    if wav_path.exists():
        for sz in ("base.en", "small.en"):
            try:
                results[f"faster_whisper_{sz}"] = bench_faster_whisper(wav_path, sz)
            except Exception as e:
                results[f"faster_whisper_{sz}_error"] = f"{type(e).__name__}: {e}"
                print(f"faster-whisper {sz} FAILED:", results[f"faster_whisper_{sz}_error"])

    try:
        results["openwakeword"] = bench_openwakeword()
    except Exception as e:
        results["openwakeword_error"] = f"{type(e).__name__}: {e}"
        print("openWakeWord FAILED:", results["openwakeword_error"])

    results["system_after"] = sys_mem()
    out_file = Path(r"C:\Projects\A-Rei\docs\phase0\speech_bench.json")
    out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved speech benchmark results to {out_file}")


if __name__ == "__main__":
    main()
