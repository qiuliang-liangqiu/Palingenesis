#!/usr/bin/env python3
"""Bounded HTTP egress helper for workers (per-box rate/budget ledger).

Workers should use this wrapper for bulk/HTTP probing instead of raw concurrent
request scripts.  It enforces a per-box request budget/time window and logs only
host/path/status/bytes (never query strings, cookies, headers or bodies).

    python3 /opt/agent/bin/egress.py --box a-01 --url http://10.0.0.1/login \
        --max-requests 2000 --max-seconds 300 --rate 20

Exit codes: 0 ok, 22 HTTP error status, 75 budget/rate exceeded.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

WORK = Path(os.environ.get("TBENCH_WORK_DIR") or "/work")


def _box_dir(code: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(code or "").strip())
    if not safe or safe in (".", ".."):
        raise SystemExit("invalid --box")
    return WORK / "teams" / safe


def _load(path: Path) -> dict:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="bounded HTTP egress helper")
    ap.add_argument("--box", required=True, help="challenge unique_code")
    ap.add_argument("--url", required=True)
    ap.add_argument("--method", default="GET", choices=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"])
    ap.add_argument("--data", default="", help="request body")
    ap.add_argument("--header", action="append", default=[], help="Header: value (repeatable)")
    ap.add_argument("--max-requests", type=int, default=2000)
    ap.add_argument("--max-seconds", type=float, default=300.0)
    ap.add_argument("--rate", type=float, default=20.0, help="requests/second soft limit")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--out", default="", help="write response body to file")
    a = ap.parse_args(argv)

    tdir = _box_dir(a.box)
    tdir.mkdir(parents=True, exist_ok=True)
    state_path = tdir / "egress.json"
    ledger_path = tdir / "egress.jsonl"
    now = time.time()
    st = _load(state_path)
    first = float(st.get("first_ts") or now)
    total = int(st.get("total") or 0)
    win_start = float(st.get("window_start") or now)
    win_count = int(st.get("window_count") or 0)
    if now - win_start >= 60.0:
        win_start, win_count = now, 0
    if total >= max(1, a.max_requests):
        print(f"egress budget exhausted: {total}/{a.max_requests} requests for {a.box}", file=sys.stderr)
        return 75
    if now - first >= max(1.0, a.max_seconds):
        print(f"egress time budget exhausted: {now - first:.1f}s/{a.max_seconds:.0f}s for {a.box}", file=sys.stderr)
        return 75
    if a.rate > 0 and win_count >= max(1, int(a.rate * 60)):
        print(f"egress rate exceeded: {win_count} req/min > {a.rate:.1f}/s for {a.box}", file=sys.stderr)
        return 75

    headers: dict[str, str] = {}
    for h in a.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    body = a.data.encode("utf-8") if a.data else None
    req = urllib.request.Request(a.url, data=body, method=a.method, headers=headers)
    status = 0
    data = b""
    err = ""
    try:
        with urllib.request.urlopen(req, timeout=a.timeout) as resp:
            status = int(resp.status)
            data = resp.read()
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            data = exc.read()
        except Exception:
            data = b""
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"[:200]

    parsed = urllib.parse.urlsplit(a.url)
    host = (parsed.hostname or "")[:120]
    path = (parsed.path or "/")[:200]
    rec = {"ts": now, "box": a.box, "method": a.method, "host": host, "path": path,
           "status": status, "bytes": len(data), "error": err}
    try:
        with ledger_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass
    st = {"first_ts": first, "total": total + 1, "window_start": win_start,
          "window_count": win_count + 1, "last_ts": now,
          "last_status": status, "max_requests": a.max_requests,
          "max_seconds": a.max_seconds, "rate": a.rate}
    _save(state_path, st)

    if err:
        print(f"egress error: {err}", file=sys.stderr)
        return 75
    if a.out:
        Path(a.out).write_bytes(data)
        print(f"status={status} bytes={len(data)} saved={a.out}")
    else:
        sys.stdout.buffer.write(data)
        if data and not data.endswith(b"\n"):
            sys.stdout.buffer.write(b"\n")
        print(f"[egress {a.box} status={status} bytes={len(data)} total={total + 1}/{a.max_requests}]", file=sys.stderr)
    return 0 if 200 <= status < 400 else 22


if __name__ == "__main__":
    raise SystemExit(main())
