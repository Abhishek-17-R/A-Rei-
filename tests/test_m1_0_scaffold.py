"""M1.0 baseline validation checks (environment, CPU-only deps, and Core package scaffold)."""
import json
import subprocess
import sys
from pathlib import Path


def test_python_312_runtime() -> None:
    assert sys.version_info[:2] == (3, 12), f"Expected Python 3.12, got {sys.version}"


def test_core_package_import() -> None:
    import arei_core

    assert arei_core.__version__ == "0.1.0"


def test_core_dependencies_importable() -> None:
    import anyio
    import fastapi
    import httpx
    import psutil
    import pydantic
    import sqlcipher3
    import win32api
    import winrt.windows.security.credentials.ui

    assert fastapi.__version__
    assert pydantic.__version__
    assert httpx.__version__
    assert psutil.__version__
    assert anyio.__name__ == "anyio"
    assert win32api.__name__ == "win32api"
    assert winrt.windows.security.credentials.ui.__name__

    conn = sqlcipher3.connect(":memory:")
    conn.execute("PRAGMA key = 'm1-0-smoke'")
    conn.execute("PRAGMA secure_delete = ON")
    assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    conn.execute("CREATE VIRTUAL TABLE t_fts USING fts5(body)")
    conn.execute("INSERT INTO t_fts(body) VALUES ('m1-0 smoke')")
    assert conn.execute("SELECT body FROM t_fts WHERE t_fts MATCH 'smoke'").fetchone()[0] == "m1-0 smoke"
    conn.close()


def test_no_forbidden_cuda_or_torch_packages() -> None:
    out = subprocess.check_output([sys.executable, "-m", "pip", "list", "--format=json"], text=True)
    pkgs = json.loads(out)
    forbidden = [
        p["name"]
        for p in pkgs
        if any(tok in p["name"].lower() for tok in ("nvidia", "cuda", "triton", "torch"))
    ]
    assert forbidden == [], f"Unexpected GPU/CUDA/torch packages installed: {forbidden}"


def test_lockfile_present() -> None:
    lock_path = Path(__file__).resolve().parents[1] / "core" / "requirements-phase1.lock.txt"
    assert lock_path.exists() and lock_path.stat().st_size > 0
