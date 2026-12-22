"""M1.6 Phase 1 packaging stage, CPU-only gate, compressed vs installed footprint measurement."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def dir_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def mb(b: int) -> float:
    return round(b / (1024 * 1024), 2)


def gib(b: int) -> float:
    return round(b / (1024 ** 3), 3)


def verify_cpu_only_dependencies(python_exe: Path) -> dict[str, object]:
    out = subprocess.check_output([str(python_exe), "-m", "pip", "list", "--format=json"], text=True)
    pkgs = json.loads(out)
    forbidden = [
        p["name"]
        for p in pkgs
        if any(tok in p["name"].lower() for tok in ("nvidia", "cuda", "triton", "torch"))
    ]
    if forbidden:
        raise RuntimeError(f"Forbidden GPU/CUDA/torch packages present: {forbidden}")
    return {"package_count": len(pkgs), "forbidden_gpu_packages": []}


def find_release_desktop_exe(release_dir: Path) -> Path:
    for candidate in ("A-Rei.exe", "desktop.exe"):
        p = release_dir / candidate
        if p.exists():
            return p
    exes = sorted(p for p in release_dir.glob("*.exe") if p.is_file())
    if not exes:
        raise FileNotFoundError(f"No compiled release desktop executable found under {release_dir}")
    return exes[0]


def main() -> None:
    root = Path(r"C:\Projects\A-Rei")
    core_python = root / "core" / ".venv" / "Scripts" / "python.exe"
    release_dir = root / "apps" / "desktop" / "src-tauri" / "target" / "release"
    release_exe = find_release_desktop_exe(release_dir)
    desktop_dist = root / "apps" / "desktop" / "dist"
    llama_cpu_dir = root / ".phase0-cache" / "llama" / "bin-cpu"
    llama_vulkan_dir = root / ".phase0-cache" / "llama" / "bin-vulkan"
    model_3b = root / ".phase0-cache" / "llama" / "qwen2.5-3b-instruct-q4_k_m.gguf"
    model_1_5b = root / ".phase0-cache" / "llama" / "qwen2.5-1.5b-instruct-q4_k_m.gguf"

    cpu_gate = verify_cpu_only_dependencies(core_python)

    # Measure real installed component sizes (excluding dev target/debug & node_modules)
    core_venv_bytes = dir_bytes(root / "core" / ".venv")
    core_src_bytes = dir_bytes(root / "core" / "src") + dir_bytes(root / "core" / "pyproject.toml") + dir_bytes(
        root / "core" / "requirements-phase1.lock.txt"
    )
    release_exe_bytes = release_exe.stat().st_size
    desktop_dist_bytes = dir_bytes(desktop_dist)
    llama_cpu_bytes = dir_bytes(llama_cpu_dir)
    llama_vulkan_bytes = dir_bytes(llama_vulkan_dir)
    model_3b_bytes = dir_bytes(model_3b)
    model_1_5b_bytes = dir_bytes(model_1_5b)

    # Build a temporary clean install_root zip for runtime + desktop + core to measure actual compressed download size
    with tempfile.TemporaryDirectory(prefix="arei-m16-stage-") as tmp:
        tmp_path = Path(tmp)
        zip_path = tmp_path / "arei-phase1-runtime.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(release_exe, f"install_root/desktop/{release_exe.name}")
            for folder, prefix in (
                (desktop_dist, "install_root/desktop/dist"),
                (root / "core" / "src", "install_root/core/src"),
                (root / "core" / ".venv", "install_root/core/.venv"),
                (llama_cpu_dir, "install_root/runtime/llama-cpu"),
            ):
                if folder.exists():
                    for f in folder.rglob("*"):
                        if f.is_file() and "__pycache__" not in f.parts:
                            zf.write(f, f"{prefix}/{f.relative_to(folder).as_posix()}")

        compressed_runtime_zip_bytes = zip_path.stat().st_size

    # Phase 1 mandatory installed baseline = desktop release + frontend + core venv/src + llama-cpu + 3B Q4_K_M
    mandatory_phase1_installed_bytes = (
        release_exe_bytes + desktop_dist_bytes + core_venv_bytes + core_src_bytes + llama_cpu_bytes + model_3b_bytes
    )
    # Note: GGUF Q4_K_M weights are already entropy-dense (~0-2% zip reduction), so compressed total adds ~model_3b_bytes
    compressed_phase1_with_3b_est_bytes = compressed_runtime_zip_bytes + model_3b_bytes

    # Add planned architecture budget reserves for D-10D headroom transparency (DB 1 GB + Cache/Logs 2 GB + Update Reserve 2.5 GB)
    reserved_budget_bytes = int((1.0 + 2.0 + 2.5) * (1024 ** 3))
    installed_plus_reserves_bytes = mandatory_phase1_installed_bytes + reserved_budget_bytes

    disk = shutil.disk_usage(root)
    report = {
        "c_drive_free_bytes": disk.free,
        "c_drive_free_gib": gib(disk.free),
        "cpu_only_dependency_gate": cpu_gate,
        "release_executable": {
            "path": str(release_exe),
            "bytes": release_exe_bytes,
            "mb": mb(release_exe_bytes),
        },
        "components_bytes": {
            "release_desktop_exe": release_exe_bytes,
            "desktop_frontend_dist": desktop_dist_bytes,
            "core_python_venv": core_venv_bytes,
            "core_source_and_lock": core_src_bytes,
            "llama_cpp_cpu_runtime": llama_cpu_bytes,
            "llama_cpp_vulkan_optional": llama_vulkan_bytes,
            "model_qwen2_5_3b_q4_k_m_baseline": model_3b_bytes,
            "model_qwen2_5_1_5b_q4_k_m_optional": model_1_5b_bytes,
        },
        "components_mb": {
            "release_desktop_exe_mb": mb(release_exe_bytes),
            "desktop_frontend_dist_mb": mb(desktop_dist_bytes),
            "core_python_venv_mb": mb(core_venv_bytes),
            "core_source_and_lock_mb": mb(core_src_bytes),
            "llama_cpp_cpu_runtime_mb": mb(llama_cpu_bytes),
            "llama_cpp_vulkan_optional_mb": mb(llama_vulkan_bytes),
            "model_qwen2_5_3b_q4_k_m_baseline_mb": mb(model_3b_bytes),
            "model_qwen2_5_1_5b_q4_k_m_optional_mb": mb(model_1_5b_bytes),
        },
        "footprint_summary": {
            "compressed_runtime_zip_mb": mb(compressed_runtime_zip_bytes),
            "compressed_phase1_with_3b_download_gib": gib(compressed_phase1_with_3b_est_bytes),
            "mandatory_phase1_installed_bytes": mandatory_phase1_installed_bytes,
            "mandatory_phase1_installed_gib": gib(mandatory_phase1_installed_bytes),
            "installed_plus_reserves_5_5gib_total_gib": gib(installed_plus_reserves_bytes),
            "target_ceiling_gib": 20.0,
            "within_20_gb_target": gib(installed_plus_reserves_bytes) <= 20.0,
        },
        "dev_workspace_artifacts_excluded_from_install_root_mb": {
            "desktop_node_modules_mb": mb(dir_bytes(root / "apps" / "desktop" / "node_modules")),
            "desktop_target_debug_mb": mb(dir_bytes(root / "apps" / "desktop" / "src-tauri" / "target" / "debug")),
            "desktop_target_release_total_mb": mb(dir_bytes(release_dir)),
        },
    }

    out = root / "docs" / "phase1" / "m1_6_footprint.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
