"""Poll the desktop with screenshots and save a frame whenever the page changes.

Used to "watch the user's browser tab" when no platform token is available:
the page numbers (score / flags / elapsed) are visible on screen, so we capture
the browser region, compare a small perceptual hash, and only keep frames that
actually changed (plus a JSONL index). Reading a frame is then a single image.

    python bin/watch_screen.py --seconds 21600 --interval 20
    python bin/watch_screen.py --once --crop 360,100,1960,1400

Frames: logs/shots/frame-<ts>.png, index: logs/shots/frames.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import time

from PIL import Image, ImageChops

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHOT = os.path.join(ROOT, "bin", "shot.ps1")
OUTDIR = os.path.join(ROOT, "logs", "shots")


def capture(dst: str) -> bool:
    try:
        subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden",
                        "-ExecutionPolicy", "Bypass", "-File", SHOT, dst],
                       check=True, capture_output=True, timeout=60)
        return os.path.exists(dst) and os.path.getsize(dst) > 1000
    except Exception as exc:  # noqa: BLE001
        print("[watch] capture failed: %s" % exc, file=sys.stderr)
        return False


def crop(img: Image.Image, box: str | None) -> Image.Image:
    if not box:
        return img
    parts = [int(x) for x in box.split(",")]
    if len(parts) != 4:
        return img
    w, h = img.size
    l, t, r, b = parts
    return img.crop((max(0, l), max(0, t), min(w, r), min(h, b)))


def fingerprint(img: Image.Image) -> tuple[str, bytes]:
    small = img.convert("L").resize((96, 54), Image.BILINEAR)
    raw = small.tobytes()
    return hashlib.sha256(raw).hexdigest(), raw


def diff_score(a: bytes, b: bytes) -> float:
    if not a or not b or len(a) != len(b):
        return 999.0
    ai = Image.frombytes("L", (96, 54), a)
    bi = Image.frombytes("L", (96, 54), b)
    d = ImageChops.difference(ai, bi)
    hist = d.histogram()
    total = sum(hist) or 1
    return sum(i * n for i, n in enumerate(hist)) / total


def save_frame(img: Image.Image, tag: str = "") -> str:
    os.makedirs(OUTDIR, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    path = os.path.join(OUTDIR, "frame-%s%s.png" % (ts, ("-" + tag) if tag else ""))
    img.save(path)
    with open(os.path.join(OUTDIR, "frames.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": int(time.time()), "file": path,
                             "size": list(img.size)}) + "\n")
    return path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--interval", type=float, default=20.0)
    ap.add_argument("--seconds", type=float, default=0, help="0 = until killed")
    ap.add_argument("--crop", default="")
    ap.add_argument("--threshold", type=float, default=1.2,
                    help="mean abs grey diff (0-255) that counts as a change")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()

    tmp = os.path.join(OUTDIR, "_tmp.png")
    os.makedirs(OUTDIR, exist_ok=True)
    started = time.time()
    last_raw: bytes = b""
    last_hash = ""
    n = 0
    while True:
        if capture(tmp):
            with Image.open(tmp) as im:
                im.load()
                region = crop(im, a.crop)
            h, raw = fingerprint(region)
            score = diff_score(last_raw, raw)
            if not last_raw or score >= a.threshold:
                path = save_frame(region, a.tag)
                print("[%s] changed (score %.1f) -> %s"
                      % (time.strftime("%H:%M:%S"), score, os.path.basename(path)))
            else:
                n += 1
                if a.once:
                    print("[%s] unchanged (score %.1f)" % (time.strftime("%H:%M:%S"), score))
            last_raw, last_hash = raw, h
        else:
            print("[%s] no frame" % time.strftime("%H:%M:%S"), file=sys.stderr)
        sys.stdout.flush()
        if a.once:
            return 0
        if a.seconds and time.time() - started > a.seconds:
            print("[watch] done")
            return 0
        time.sleep(max(5.0, a.interval))


if __name__ == "__main__":
    raise SystemExit(main())
