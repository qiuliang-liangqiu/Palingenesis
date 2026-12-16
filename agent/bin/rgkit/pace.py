"""pace: is the harness sustaining the throughput the leaderboard actually rewards?

Measured on the public leaderboard (40 entries, same set):
  median total calls 12,246 over ~8h  ->  ~25 calls/min sustained
  corr(calls, flags) = 0.60   corr(sessions, flags) = 0.20   corr(hours, flags) = 0.16

So the thing that separates a 40-flag run from a 95-flag run is not the number of
rules or the shape of the graph: it is how many LLM turns you actually get per
minute, for how many hours, with how little waste. This command prints that.

Usage:
    python bin/rgkit/pace.py --run <rundir>
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import time

BAND = {"calls_per_min_low": 12, "calls_per_min_ok": 25, "calls_per_min_high": 70,
        "total_calls_target": 10000, "max_gap_min": 20, "boxes_in_flight": 3}


def load_usage(path):
    out = []
    for line in open(path, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        u = r.get("usage") or {}
        calls = int(u.get("calls") or 0)
        if calls:
            out.append({"t": float(r.get("t") or 0), "calls": calls,
                        "secs": float(r.get("secs") or 0), "code": r.get("code") or "",
                        "role": r.get("role") or ""})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="", help="run dir (default: newest with teams usage)")
    ap.add_argument("--teams", default="")
    a = ap.parse_args()
    teams = a.teams or os.path.join("teams")
    files = glob.glob(os.path.join(teams, "*", "usage.jsonl"))
    rows = []
    for f in files:
        rows += load_usage(f)
    if not rows:
        print("no usage.jsonl under %s (nothing metered yet)" % teams)
        return 1
    rows.sort(key=lambda r: r["t"])
    t0, t1 = rows[0]["t"], rows[-1]["t"]
    span_min = max(1e-9, (t1 - t0) / 60.0)
    calls = sum(r["calls"] for r in rows)
    cpm = calls / span_min
    gaps = [(rows[i + 1]["t"] - rows[i]["t"]) / 60.0 for i in range(len(rows) - 1)]
    gap_max = max(gaps) if gaps else 0.0
    per_box = {}
    for r in rows:
        per_box[r["code"]] = per_box.get(r["code"], 0) + r["calls"]
    boxes = len([k for k, v in per_box.items() if v])
    in_flight = 0
    for r in rows:
        n = sum(1 for x in rows if x["t"] <= r["t"] < x["t"] + max(60.0, x["secs"]))
        in_flight = max(in_flight, n)

    def mark(ok):
        return "ok" if ok else "LOW"

    print("calls          %d" % calls)
    print("span           %.1f min (%.2f h)" % (span_min, span_min / 60))
    print("calls/min      %.1f   [%s]  band %d..%d, leaderboard median 25"
          % (cpm, mark(cpm >= BAND["calls_per_min_low"]), BAND["calls_per_min_low"], BAND["calls_per_min_high"]))
    print("total calls    %d       [%s]  target >= %d (median of 40 leaderboard runs)"
          % (calls, mark(calls >= BAND["total_calls_target"]), BAND["total_calls_target"]))
    print("longest gap    %.0f min  [%s]  cap %d min" % (gap_max, mark(gap_max <= BAND["max_gap_min"]), BAND["max_gap_min"]))
    print("boxes touched  %d (calls/box median %.0f)"
          % (boxes, sorted(per_box.values())[len(per_box) // 2] if per_box else 0))
    print("peak in flight %d        [%s]  target >= %d" % (in_flight, mark(in_flight >= BAND["boxes_in_flight"]), BAND["boxes_in_flight"]))
    verdict = (cpm >= BAND["calls_per_min_ok"] and gap_max <= BAND["max_gap_min"]
               and calls >= BAND["total_calls_target"])
    print("\nPACE %s" % ("OK (throughput is in leaderboard range)" if verdict else "TOO SLOW (this is the real gap, not the rules)"))
    return 0 if verdict else 2


if __name__ == "__main__":
    raise SystemExit(main())
