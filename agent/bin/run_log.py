#!/usr/bin/env python3
"""Read a TSecBench run's sandbox log (the "查看沙箱日志" panel) from the CLI.

The UI streams it over a WebSocket:
    wss://<host>/api/v1/runs/<id>/logs/ws?access_token=<localStorage.token>
Each frame is JSON: {"seq":N,"tag":"RUN","message":"[trace ..] CALL bash ...","time":...}

We drive the logged-in Edge (CDP) so no token ever leaves the browser page:

    python bin/run_log.py --run 56870 --seconds 15 --tail 30
    python bin/run_log.py --run 56870 --seconds 30 --grep "CALL|FLAG|answer"

Exit codes: 0 ok, 2 no messages / CDP down.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CDP_FETCH = os.path.join(ROOT, "bin", "cdp_fetch.py")


def js(expr: str, timeout: int = 120) -> str:
    cp = subprocess.run([sys.executable, CDP_FETCH, "--js", expr],
                        capture_output=True, text=True, timeout=timeout)
    lines = [l for l in (cp.stdout or "").strip().splitlines() if l.strip()]
    return lines[-1] if lines else ""


def collect(run: int, seconds: int) -> list:
    expr = (
        "(async()=>{const tok=localStorage.getItem('token');"
        "const u='wss://'+location.host+'/api/v1/runs/%d/logs/ws?access_token='+encodeURIComponent(tok);"
        "const out=[];const ws=new WebSocket(u);"
        "ws.onmessage=e=>{try{out.push(JSON.parse(String(e.data)))}catch(_){out.push({message:String(e.data)})}};"
        "await new Promise(r=>setTimeout(r,%d));try{ws.close()}catch(e){};"
        "return JSON.stringify(out.slice(-400));})()" % (run, seconds * 1000)
    )
    raw = js(expr, timeout=seconds + 90)
    try:
        return json.loads(raw)
    except Exception:
        return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=int, required=True)
    ap.add_argument("--seconds", type=int, default=12)
    ap.add_argument("--tail", type=int, default=30)
    ap.add_argument("--grep", default="", help="only lines matching this regex")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    rows = collect(a.run, a.seconds)
    if a.grep:
        import re
        rx = re.compile(a.grep)
        rows = [r for r in rows if rx.search(str(r.get("message", "")))]
    rows = rows[-a.tail:]
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0 if rows else 2
    if not rows:
        print("[log] no messages (CDP down, session expired, or run too old)", file=sys.stderr)
        return 2
    for r in rows:
        ts = str(r.get("time") or "")[11:19]
        print("%s %s" % (ts, str(r.get("message", ""))[:300]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
