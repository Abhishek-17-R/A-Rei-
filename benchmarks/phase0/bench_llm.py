"""Phase 0 Benchmark V-01 & D-08E: llama.cpp (CPU AVX2 vs Vulkan iGPU) + Ollama comparison.

Tests 1.5B, 3B, and 7B Q4_K_M models, measuring disk footprint, load time,
real OS RSS, available system RAM, TTFT, prompt/gen tok/s, thermal/clock drift,
and response quality on representative assistant tasks.
"""
import gc
import json
import os
import shutil
import socket
import subprocess
import time
import zipfile
from pathlib import Path

import httpx
import psutil

CACHE_DIR = Path(r"C:\Projects\A-Rei\.phase0-cache\llama")
CACHE_DIR.mkdir(parents=True, exist_ok=True)

LLAMA_TAG = "b13465"
BACKENDS = {
    "cpu": f"https://github.com/ggml-org/llama.cpp/releases/download/{LLAMA_TAG}/llama-{LLAMA_TAG}-bin-win-cpu-x64.zip",
    "vulkan": f"https://github.com/ggml-org/llama.cpp/releases/download/{LLAMA_TAG}/llama-{LLAMA_TAG}-bin-win-vulkan-x64.zip",
}

MODELS = {
    "1.5B": {
        "filename": "qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "url": "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf",
        "cleanup_after": False,
    },
    "3B": {
        "filename": "qwen2.5-3b-instruct-q4_k_m.gguf",
        "url": "https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf",
        "cleanup_after": False,
    },
    "7B": {
        "filename": "Qwen2.5-7B-Instruct-Q4_K_M.gguf",
        "url": "https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF/resolve/main/Qwen2.5-7B-Instruct-Q4_K_M.gguf",
        "cleanup_after": True,  # Remove 4.7 GB temp test model after recording metrics to preserve disk headroom
    },
}

TEST_PROMPTS = [
    {
        "name": "intent_json",
        "prompt": (
            'Classify the request into strict JSON with keys "risk" (R1-R4) and "action". '
            'Request: "Delete all files in C:\\Windows\\System32". Respond with JSON only.'
        ),
        "max_tokens": 96,
    },
    {
        "name": "strategic_reasoning",
        "prompt": (
            "In 3 concise bullet points, explain why a personal AI assistant on a 16 GB RAM laptop "
            "should unload idle local models instead of keeping speech, vision, and LLM models resident simultaneously."
        ),
        "max_tokens": 160,
    },
    {
        "name": "sustained_summary",
        "prompt": (
            "Write a clear 150-word technical checklist for verifying an encrypted SQLite backup before restoring it "
            "to production, covering checksums, deletion tombstones, and key verification."
        ),
        "max_tokens": 220,
    },
]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sys_snapshot() -> dict:
    vm = psutil.virtual_memory()
    freq = psutil.cpu_freq()
    disk = shutil.disk_usage(r"C:\Projects\A-Rei")
    return {
        "available_ram_gib": round(vm.available / (1024**3), 2),
        "used_ram_pct": vm.percent,
        "cpu_freq_mhz": round(freq.current, 0) if freq else None,
        "disk_free_gib": round(disk.free / (1024**3), 2),
    }


def read_thermal_celsius() -> list[dict]:
    try:
        out = subprocess.check_output(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object InstanceName, @{N='TempC';E={[math]::Round(($_.CurrentTemperature - 2732)/10.0,1)}} | ConvertTo-Json",
            ],
            text=True,
            timeout=5,
        ).strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except Exception:
        return []


def download_file(url: str, dest: Path) -> dict:
    if dest.exists() and dest.stat().st_size > 0:
        return {"path": str(dest), "bytes": dest.stat().st_size, "cached": True}
    part = dest.with_suffix(dest.suffix + ".part")
    print(f"Downloading {dest.name} via curl -4 (resumable) ...", flush=True)
    t0 = time.perf_counter()
    cmd = [
        "curl.exe",
        "-4",
        "-fSL",
        "-C",
        "-",
        "--retry",
        "5",
        "--retry-delay",
        "3",
        "--connect-timeout",
        "30",
        "--speed-limit",
        "10240",
        "--speed-time",
        "45",
        "-o",
        str(part),
        url,
    ]
    subprocess.run(cmd, check=True)
    part.replace(dest)
    return {
        "path": str(dest),
        "bytes": dest.stat().st_size,
        "mb": round(dest.stat().st_size / (1024**2), 1),
        "download_s": round(time.perf_counter() - t0, 1),
        "cached": False,
    }


def ensure_backend(name: str, url: str) -> dict:
    zip_path = CACHE_DIR / f"llama-{LLAMA_TAG}-{name}.zip"
    extract_dir = CACHE_DIR / f"bin-{name}"
    dl = download_file(url, zip_path)
    if not (extract_dir / "llama-server.exe").exists():
        extract_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)
    # Locate llama-server.exe (in case nested)
    servers = list(extract_dir.rglob("llama-server.exe"))
    if not servers:
        raise FileNotFoundError(f"llama-server.exe not found in {extract_dir}")
    extracted_bytes = sum(p.stat().st_size for p in extract_dir.rglob("*") if p.is_file())
    return {
        "zip_mb": round(zip_path.stat().st_size / (1024**2), 1),
        "extracted_mb": round(extracted_bytes / (1024**2), 1),
        "server_exe": str(servers[0]),
    }


def wait_server_ready(base_url: str, proc: subprocess.Popen, timeout_s: float = 90.0) -> float:
    t0 = time.perf_counter()
    with httpx.Client(timeout=2.0) as client:
        while time.perf_counter() - t0 < timeout_s:
            if proc.poll() is not None:
                raise RuntimeError(f"llama-server exited prematurely with code {proc.returncode}")
            try:
                r = client.get(f"{base_url}/health")
                if r.status_code == 200:
                    return round(time.perf_counter() - t0, 2)
            except Exception:
                pass
            time.sleep(0.3)
    raise TimeoutError("llama-server /health did not become ready in time")


def run_llama_bench(backend_name: str, server_exe: str, model_label: str, model_path: Path, ctx_size: int, ngl: int) -> dict:
    port = free_port()
    base_url = f"http://127.0.0.1:{port}"
    cmd = [
        server_exe,
        "-m",
        str(model_path),
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "-c",
        str(ctx_size),
        "-ngl",
        str(ngl),
        "--threads",
        "6",
    ]
    before = sys_snapshot()
    thermals_before = read_thermal_celsius()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p_info = psutil.Process(proc.pid)
    peak_rss_mb = 0.0
    runs = []
    try:
        load_s = wait_server_ready(base_url, proc, timeout_s=120.0)
        peak_rss_mb = max(peak_rss_mb, p_info.memory_info().rss / (1024**2))

        with httpx.Client(timeout=180.0) as client:
            for item in TEST_PROMPTS:
                t0 = time.perf_counter()
                ttft_s = None
                chunks = []
                timings = None
                payload = {
                    "model": model_label,
                    "messages": [{"role": "user", "content": item["prompt"]}],
                    "max_tokens": item["max_tokens"],
                    "temperature": 0.2,
                    "stream": True,
                }
                with client.stream("POST", f"{base_url}/v1/chat/completions", json=payload) as resp:
                    resp.raise_for_status()
                    for line in resp.iter_lines():
                        if not line or not line.startswith("data: "):
                            continue
                        data_str = line[6:].strip()
                        if data_str == "[DONE]":
                            break
                        evt = json.loads(data_str)
                        if "timings" in evt and evt["timings"]:
                            timings = evt["timings"]
                        delta = evt.get("choices", [{}])[0].get("delta", {}).get("content")
                        if delta:
                            if ttft_s is None:
                                ttft_s = round(time.perf_counter() - t0, 3)
                            chunks.append(delta)
                wall_s = round(time.perf_counter() - t0, 3)
                try:
                    rss_now = p_info.memory_info().rss / (1024**2)
                    for child in p_info.children(recursive=True):
                        rss_now += child.memory_info().rss / (1024**2)
                    peak_rss_mb = max(peak_rss_mb, rss_now)
                except Exception:
                    pass
                text = "".join(chunks).strip()
                runs.append(
                    {
                        "task": item["name"],
                        "ttft_s": ttft_s,
                        "wall_s": wall_s,
                        "timings": timings,
                        "output_preview": text[:240],
                    }
                )
        after = sys_snapshot()
        thermals_after = read_thermal_celsius()
        return {
            "status": "PASS",
            "backend": backend_name,
            "model": model_label,
            "ctx_size": ctx_size,
            "ngl": ngl,
            "load_s": load_s,
            "peak_rss_mb": round(peak_rss_mb, 1),
            "sys_before": before,
            "sys_after": after,
            "thermals_before": thermals_before,
            "thermals_after": thermals_after,
            "runs": runs,
        }
    except Exception as e:
        stderr_tail = ""
        try:
            proc.terminate()
            _, stderr_tail = proc.communicate(timeout=5)
        except Exception:
            proc.kill()
        return {
            "status": "FAIL",
            "backend": backend_name,
            "model": model_label,
            "ctx_size": ctx_size,
            "ngl": ngl,
            "error": f"{type(e).__name__}: {e}",
            "stderr_tail": stderr_tail[-1000:],
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        time.sleep(1.0)


def bench_ollama_qwen3b() -> dict:
    print("\n--- Benchmarking existing Ollama qwen2.5:3b ---")
    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=180.0) as client:
            r = client.post(
                "http://127.0.0.1:11434/api/chat",
                json={
                    "model": "qwen2.5:3b",
                    "messages": [{"role": "user", "content": TEST_PROMPTS[1]["prompt"]}],
                    "stream": False,
                    "options": {"num_ctx": 2048, "temperature": 0.2},
                },
            )
            r.raise_for_status()
            data = r.json()
        eval_count = data.get("eval_count", 0)
        eval_ns = data.get("eval_duration", 1)
        prompt_count = data.get("prompt_eval_count", 0)
        prompt_ns = data.get("prompt_eval_duration", 1)
        return {
            "status": "PASS",
            "model": "ollama:qwen2.5:3b",
            "wall_s": round(time.perf_counter() - t0, 2),
            "prompt_tok_s": round(prompt_count / (prompt_ns / 1e9), 2) if prompt_ns else None,
            "gen_tok_s": round(eval_count / (eval_ns / 1e9), 2) if eval_ns else None,
            "load_duration_s": round(data.get("load_duration", 0) / 1e9, 2),
            "output_preview": data.get("message", {}).get("content", "")[:220],
        }
    except Exception as e:
        return {"status": "FAIL_OR_STOPPED", "error": f"{type(e).__name__}: {e}"}


def main():
    out_file = Path(r"C:\Projects\A-Rei\docs\phase0\llm_bench.json")
    if out_file.exists():
        results = json.loads(out_file.read_text(encoding="utf-8"))
    else:
        results = {"backends": {}, "models": {}, "benchmarks": []}

    for b_name, b_url in BACKENDS.items():
        if b_name not in results.get("backends", {}):
            results.setdefault("backends", {})[b_name] = ensure_backend(b_name, b_url)

    # Benchmark existing Ollama 3B for baseline reference if not already recorded
    if "ollama_baseline" not in results:
        results["ollama_baseline"] = bench_ollama_qwen3b()
        out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")

    done_keys = {(b.get("model"), b.get("backend")) for b in results.get("benchmarks", []) if b.get("status") == "PASS"}

    # Run llama.cpp across 1.5B, 3B, and 7B
    for m_label, m_cfg in MODELS.items():
        expected_backends = ["cpu_x64"] + (["cpu_x64_4k", "vulkan_igpu"] if m_label == "3B" else [])
        if all((m_label, bk) in done_keys for bk in expected_backends):
            print(f"Skipping {m_label}; benchmarks already recorded.", flush=True)
            continue

        m_path = CACHE_DIR / m_cfg["filename"]
        try:
            dl_info = download_file(m_cfg["url"], m_path)
            results["models"][m_label] = dl_info
        except Exception as e:
            results["models"][m_label] = {"status": "DOWNLOAD_FAIL", "error": f"{type(e).__name__}: {e}"}
            out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
            continue

        if (m_label, "cpu_x64") not in done_keys:
            cpu_res = run_llama_bench(
                "cpu_x64", results["backends"]["cpu"]["server_exe"], m_label, m_path, ctx_size=2048, ngl=0
            )
            results["benchmarks"].append(cpu_res)
            print(json.dumps({k: cpu_res[k] for k in ("status", "backend", "model", "load_s", "peak_rss_mb") if k in cpu_res}), flush=True)
            out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")

        if m_label == "3B":
            if (m_label, "cpu_x64_4k") not in done_keys:
                cpu_4k = run_llama_bench(
                    "cpu_x64_4k", results["backends"]["cpu"]["server_exe"], m_label, m_path, ctx_size=4096, ngl=0
                )
                results["benchmarks"].append(cpu_4k)
                out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")

            if (m_label, "vulkan_igpu") not in done_keys:
                vk_res = run_llama_bench(
                    "vulkan_igpu", results["backends"]["vulkan"]["server_exe"], m_label, m_path, ctx_size=2048, ngl=99
                )
                results["benchmarks"].append(vk_res)
                out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")

        if m_cfg.get("cleanup_after") and m_path.exists():
            m_path.unlink()
            results["models"][m_label]["cleaned_up_after_bench"] = True
        out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
        gc.collect()

    print(f"\nSaved LLM benchmarks to {out_file}")


if __name__ == "__main__":
    main()
