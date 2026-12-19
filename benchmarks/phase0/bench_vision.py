"""Phase 0 Benchmark V-02 (Vision/OCR): mss Screen Capture Timing, RapidOCR ONNX, PyMuPDF."""
import json
import os
import time
from pathlib import Path

import fitz  # pymupdf
import mss
import numpy as np
import psutil
from PIL import Image, ImageDraw, ImageFont
from rapidocr_onnxruntime import RapidOCR

CACHE_DIR = Path(r"C:\Projects\A-Rei\.phase0-cache\vision")
CACHE_DIR.mkdir(parents=True, exist_ok=True)
PROC = psutil.Process(os.getpid())


def rss_mb() -> float:
    return round(PROC.memory_info().rss / (1024 * 1024), 1)


def bench_mss_capture() -> dict:
    # Captures to memory only (does NOT save personal screen content)
    t0 = time.perf_counter()
    with mss.mss() as sct:
        mon = sct.monitors[1]
        img = sct.grab(mon)
        arr = np.asarray(img)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "width": mon["width"],
        "height": mon["height"],
        "capture_ms": elapsed_ms,
        "array_shape": list(arr.shape),
    }


def make_synthetic_ui_image(path: Path) -> list[str]:
    expected_lines = [
        "A-REI SYSTEM STATUS: LEVEL 2 PREPARE MODE",
        "CORE DAEMON: CONNECTED VIA NAMED PIPE",
        "EMERGENCY STOP HOTKEY: CTRL + ALT + F12",
        "MEMORY POLICY: LOCAL_ONLY DEFAULT ACTIVE",
        "RAM GOVERNOR: AVAILABLE HEADROOM MONITORED",
    ]
    img = Image.new("RGB", (1920, 1080), color=(24, 26, 32))
    draw = ImageDraw.Draw(img)
    font = ImageFont.load_default(size=28)
    y = 120
    for line in expected_lines:
        draw.text((100, y), line, fill=(240, 244, 248), font=font)
        y += 90
    img.save(path)
    return expected_lines


def bench_rapidocr(img_path: Path, expected_lines: list[str]) -> dict:
    rss_before = rss_mb()
    t0 = time.perf_counter()
    ocr = RapidOCR()
    load_s = round(time.perf_counter() - t0, 3)

    t1 = time.perf_counter()
    result, elapse = ocr(str(img_path))
    ocr_s = round(time.perf_counter() - t1, 3)

    recognized = [item[1] for item in (result or [])]
    joined = " | ".join(recognized).upper()
    matched = sum(1 for line in expected_lines if line.split(":")[0] in joined)

    return {
        "load_s": load_s,
        "ocr_1080p_s": ocr_s,
        "lines_detected": len(recognized),
        "expected_headers_matched": f"{matched}/{len(expected_lines)}",
        "sample_recognized": recognized[:5],
        "rss_before_mb": rss_before,
        "rss_after_mb": rss_mb(),
    }


def bench_pymupdf() -> dict:
    pdf_path = CACHE_DIR / "synthetic_test.pdf"
    doc = fitz.open()
    for i in range(5):
        page = doc.new_page()
        page.insert_text((72, 72), f"A-Rei Phase 0 PDF Page {i+1}\nOwner-First Authority Verification.\n" * 20)
    doc.save(pdf_path)
    doc.close()

    t0 = time.perf_counter()
    doc = fitz.open(pdf_path)
    text_len = sum(len(p.get_text()) for p in doc)
    pix = doc[0].get_pixmap(dpi=150)
    doc.close()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "pages": 5,
        "extracted_chars": text_len,
        "render_page0_size": [pix.width, pix.height],
        "extract_and_render_ms": elapsed_ms,
    }


def main():
    results = {}
    try:
        results["mss_capture"] = bench_mss_capture()
    except Exception as e:
        results["mss_error"] = f"{type(e).__name__}: {e}"

    img_path = CACHE_DIR / "synthetic_1080p.png"
    expected = make_synthetic_ui_image(img_path)
    try:
        results["rapidocr"] = bench_rapidocr(img_path, expected)
    except Exception as e:
        results["rapidocr_error"] = f"{type(e).__name__}: {e}"

    try:
        results["pymupdf"] = bench_pymupdf()
    except Exception as e:
        results["pymupdf_error"] = f"{type(e).__name__}: {e}"

    out_file = Path(r"C:\Projects\A-Rei\docs\phase0\vision_bench.json")
    out_file.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))
    print(f"\nSaved vision benchmark results to {out_file}")


if __name__ == "__main__":
    main()
