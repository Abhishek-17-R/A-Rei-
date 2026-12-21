"""M1.0 disk footprint measurement script."""
import json
import shutil
import subprocess
import sys
from pathlib import Path


def dir_bytes(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def mb(b: int) -> float:
    return round(b / (1024 * 1024), 2)


def main() -> None:
    root = Path(r"C:\Projects\A-Rei")
    disk = shutil.disk_usage(root)
    data = {
        "c_drive_used_bytes": disk.used,
        "c_drive_free_bytes": disk.free,
        "c_drive_free_gib": round(disk.free / (1024**3), 2),
        "sizes_mb": {
            "core_venv_mb": mb(dir_bytes(root / "core" / ".venv")),
            "desktop_node_modules_mb": mb(dir_bytes(root / "apps" / "desktop" / "node_modules")),
            "desktop_dist_mb": mb(dir_bytes(root / "apps" / "desktop" / "dist")),
            "desktop_src_tauri_target_mb": mb(dir_bytes(root / "apps" / "desktop" / "src-tauri" / "target")),
        },
    }
    out = root / "docs" / "phase1" / "m1_0_footprint.json"
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
