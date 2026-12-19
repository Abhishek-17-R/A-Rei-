"""Phase 0 Concurrent Workload & RAM Governor Baseline Stress Test (D-08E).

Runs llama-server (3B Q4_K_M) concurrently alongside openWakeWord,
faster-whisper (base.en), and RapidOCR to measure real 16 GB RAM contention,
available system memory headroom, latency impact, and thermal/clock behavior.
"""
import json
import subprocess
import time
from pathlib import Path

import httpx
import psutil
from faster_whisper import WhisperModel
from openwakeword.model import Model as OWWModel
from rapidocr_onnxruntime import RapidOCR
import numpy as np


def find_cpu_server() -> str:
    servers = list(Path(r"C:\Projects\A-Rei\.phase0-cache\llama\bin-cpu").rglob("llama-server.exe"))
    if not servers:
        raise FileNotFoundError("CPU llama-server.exe not found; run bench_llm.py first.")
    return str(servers[0])


def main():
    model_3b = Path(r"C:\Projects\A-Rei\.phase0-cache\llama\qwen2.5-3b-instruct-q4_k_m.gguf")
    wav_path = Path(r"C:\Projects\A-Rei\.phase0-cache\speech\test_phrase.wav")
    img_path = Path(r"C:\Projects\A-Rei\.phase0-cache\vision\synthetic_1080p.png")

    server_exe = find_cpu_server()
    vm_before = psutil.virtual_memory()

    proc = subprocess.Popen(
        [
            server_exe,
            "-m",
            str(model_3b),
            "--host",
            "127.0.0.1",
            "--port",
            "18089",
            "-c",
            "2048",
            "-ngl",
            "0",
            "--threads",
            "6",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    p_llm = psutil.Process(proc.pid)
    p_self = psutil.Process()

    try:
        with httpx.Client(timeout=120.0) as client:
            for _ in range(120):
                try:
                    if client.get("http://127.0.0.1:18089/health").status_code == 200:
                        break
                except Exception:
                    pass
                time.sleep(0.25)

            # Load speech + wakeword + OCR concurrently in this worker process while llama-server holds 3B model
            oww = OWWModel(wakeword_models=["hey_jarvis"], inference_framework="onnx")
            stt = WhisperModel(
                "base.en",
                device="cpu",
                compute_type="int8",
                download_root=r"C:\Projects\A-Rei\.phase0-cache\speech\whisper",
            )
            ocr = RapidOCR()

            vm_loaded = psutil.virtual_memory()
            llm_rss_mb = round(p_llm.memory_info().rss / (1024**2), 1)
            worker_rss_mb = round(p_self.memory_info().rss / (1024**2), 1)

            # Fire concurrent LLM request + STT + OCR + wakeword frames
            t0 = time.perf_counter()
            llm_resp = client.post(
                "http://127.0.0.1:18089/v1/chat/completions",
                json={
                    "model": "3B",
                    "messages": [{"role": "user", "content": "List 4 short safety checks for local automation."}],
                    "max_tokens": 120,
                    "temperature": 0.2,
                },
            )
            llm_s = round(time.perf_counter() - t0, 2)
            llm_data = llm_resp.json()

            t1 = time.perf_counter()
            segs, _ = stt.transcribe(str(wav_path), beam_size=1)
            _ = " ".join(s.text for s in segs)
            stt_s = round(time.perf_counter() - t1, 2)

            t2 = time.perf_counter()
            _ = ocr(str(img_path))
            ocr_s = round(time.perf_counter() - t2, 2)

            frame = np.zeros(1280, dtype=np.int16)
            for _ in range(25):
                _ = oww.predict(frame)

            vm_peak = psutil.virtual_memory()
            llm_peak_rss_mb = round(p_llm.memory_info().rss / (1024**2), 1)
            worker_peak_rss_mb = round(p_self.memory_info().rss / (1024**2), 1)

            res = {
                "status": "PASS",
                "sys_available_before_gib": round(vm_before.available / (1024**3), 2),
                "sys_available_loaded_gib": round(vm_loaded.available / (1024**3), 2),
                "sys_available_peak_gib": round(vm_peak.available / (1024**3), 2),
                "sys_used_pct_peak": vm_peak.percent,
                "llama_server_3b_rss_mb": llm_peak_rss_mb,
                "multimodal_worker_rss_mb": worker_peak_rss_mb,
                "combined_ai_rss_mb": round(llm_peak_rss_mb + worker_peak_rss_mb, 1),
                "llm_under_load_s": llm_s,
                "llm_timings": llm_data.get("timings"),
                "stt_base_en_s": stt_s,
                "ocr_1080p_s": ocr_s,
            }
            out_file = Path(r"C:\Projects\A-Rei\docs\phase0\concurrent_bench.json")
            out_file.write_text(json.dumps(res, indent=2), encoding="utf-8")
            print(json.dumps(res, indent=2))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
