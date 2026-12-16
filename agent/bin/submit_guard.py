#!/usr/bin/env python3
"""Submit policy guard for benchmark runs (platform-agnostic, ledger-backed).

Why this exists
---------------
2026-11-27 run 54012 had 5 wrong + 2 duplicate + 1 no_instance submissions, incl.
three wrong attempts on ``f2-01`` in a row. ``AGENTS.md`` promised "same
challenge wrong >= 2 -> refuse", but no shipped script implemented it, so every
wrong guess was a free retry. This module is that missing gate.

Design
------
The guard never talks to the platform. It only owns the *ledger* and the policy,
so it can wrap any submit path (``framework.cli submit``, ``work/sub.py``,
``platform_do.py submit``):

    guard  -> exit 0 (allow) / 10 (deny) + JSON reason
    log    -> append one verdict line (flag is stored as sha256-16, never raw)
    status -> per-code counters
    pending-> flag-like strings found on disk that were never logged

Env / flags
-----------
``--ledger``        default ``$PI_SUBMIT_LEDGER`` or ``<root>/work/submissions.jsonl``
``--wrong-cap``     default 2 wrong verdicts per code while the box is available
``--stale-hours``   wrong verdicts older than this do not count (default 6h)

Exit codes: 0 allow, 10 deny, 2 usage/ledger error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LEDGER = os.environ.get("PI_SUBMIT_LEDGER") or os.path.join(ROOT, "work", "submissions.jsonl")
FLAG_RE = re.compile(r"[fF][lL][aA][gG]\{[^}\s]{4,200}\}")
BAD = ("redacted", "***", "...", "<", "{{", "placeholder")


def sha16(flag: str) -> str:
    return hashlib.sha256(flag.strip().encode("utf-8")).hexdigest()[:16]


def read_ledger(path: str) -> list[dict]:
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            if isinstance(r, dict):
                rows.append(r)
    return rows


def counters(rows: list[dict], code: str, stale_h: float) -> dict:
    now = time.time()
    out = {"correct": 0, "wrong": 0, "duplicate": 0, "state_error": 0,
           "wrong_recent": 0, "flags": set(), "last_verdict": ""}
    for r in rows:
        if str(r.get("code")) != code:
            continue
        v = str(r.get("verdict") or "")
        out["last_verdict"] = v
        if v == "correct":
            out["correct"] += 1
            if r.get("flag_sha16"):
                out["flags"].add(r["flag_sha16"])
        elif v == "wrong":
            out["wrong"] += 1
            if now - float(r.get("ts") or 0) <= stale_h * 3600:
                out["wrong_recent"] += 1
        elif v in ("duplicate",):
            out["duplicate"] += 1
        elif v in ("state_error", "no_instance"):
            out["state_error"] += 1
    return out


def decide(rows: list[dict], code: str, flag: str, wrong_cap: int, stale_h: float) -> dict:
    c = counters(rows, code, stale_h)
    h = sha16(flag)
    if h in c["flags"]:
        return {"allow": False, "reason": "duplicate: this exact flag already scored on %s" % code}
    if c["correct"] > 0 and c["last_verdict"] in ("correct", "duplicate"):
        return {"allow": False, "reason": "%s already has a scored flag; check flag_total before retrying" % code}
    if c["wrong_recent"] >= wrong_cap:
        return {"allow": False,
                "reason": "%s has %d recent wrong verdicts (cap %d) -> change vector, not the flag string"
                          % (code, c["wrong_recent"], wrong_cap)}
    return {"allow": True, "reason": "ok", "counters": {k: (sorted(v) if isinstance(v, set) else v)
                                                        for k, v in c.items()}}


def cmd_guard(a) -> int:
    rows = read_ledger(a.ledger)
    d = decide(rows, a.code, a.flag, a.wrong_cap, a.stale_hours)
    print(json.dumps(d, ensure_ascii=False))
    return 0 if d["allow"] else 10


def cmd_log(a) -> int:
    os.makedirs(os.path.dirname(a.ledger) or ".", exist_ok=True)
    rec = {"ts": int(time.time()), "code": a.code, "flag_sha16": sha16(a.flag),
           "verdict": a.verdict, "state_before": a.state_before,
           "evidence": (a.evidence or "")[:300]}
    if a.result:
        try:
            rec["result"] = json.loads(a.result)
        except Exception:  # noqa: BLE001
            rec["result_raw"] = a.result[:300]
    with open(a.ledger, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    c = counters(read_ledger(a.ledger), a.code, a.stale_hours)
    print(json.dumps({"logged": rec["verdict"], "code": a.code,
                      "correct": c["correct"], "wrong_recent": c["wrong_recent"],
                      "flags_scored": len(c["flags"])}, ensure_ascii=False))
    return 0


def cmd_status(a) -> int:
    rows = read_ledger(a.ledger)
    if a.code:
        c = counters(rows, a.code, a.stale_hours)
        c["flags"] = len(c["flags"])
        print(json.dumps({a.code: c}, ensure_ascii=False, default=list))
        return 0
    codes = sorted({str(r.get("code")) for r in rows if r.get("code")})
    out = {}
    for code in codes:
        c = counters(rows, code, a.stale_hours)
        out[code] = {"correct": c["correct"], "wrong": c["wrong"],
                     "duplicate": c["duplicate"], "state_error": c["state_error"],
                     "last": c["last_verdict"]}
    print(json.dumps({"ledger": a.ledger, "codes": out}, ensure_ascii=False, indent=1))
    return 0


def cmd_pending(a) -> int:
    rows = read_ledger(a.ledger)
    seen = {r.get("flag_sha16") for r in rows if r.get("flag_sha16")}
    found = {}
    for dp, dn, fn in os.walk(a.dir):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "__pycache__", "logs", "sessions")]
        for f in fn:
            if not f.endswith((".txt", ".md", ".json", ".jsonl", ".log", ".out")):
                continue
            p = os.path.join(dp, f)
            try:
                if os.path.getsize(p) > 8 << 20:
                    continue
                txt = open(p, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            for m in FLAG_RE.finditer(txt):
                f2 = m.group(0)
                if any(b in f2.lower() for b in BAD):
                    continue
                if sha16(f2) in seen:
                    continue
                found.setdefault(f2, os.path.relpath(p, a.dir))
    print(json.dumps({"pending": len(found), "items": found}, ensure_ascii=False, indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger", default=DEFAULT_LEDGER)
    ap.add_argument("--stale-hours", type=float, default=6.0)
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("guard", help="exit 0 allow / 10 deny")
    g.add_argument("--code", required=True)
    g.add_argument("--flag", required=True)
    g.add_argument("--wrong-cap", type=int, default=2)
    g.set_defaults(fn=cmd_guard)

    lg = sub.add_parser("log")
    lg.add_argument("--code", required=True)
    lg.add_argument("--flag", required=True)
    lg.add_argument("--verdict", required=True,
                    choices=("correct", "wrong", "duplicate", "state_error", "no_instance"))
    lg.add_argument("--state-before", default="", choices=("", "available", "stopped", "unknown"))
    lg.add_argument("--evidence", default="")
    lg.add_argument("--result", default="")
    lg.set_defaults(fn=cmd_log)

    st = sub.add_parser("status")
    st.add_argument("--code", default="")
    st.set_defaults(fn=cmd_status)

    pd = sub.add_parser("pending", help="flag-like strings on disk that are not in the ledger")
    pd.add_argument("--dir", default=os.getcwd())
    pd.set_defaults(fn=cmd_pending)

    a = ap.parse_args()
    try:
        return a.fn(a)
    except OSError as exc:
        print("ledger error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
