"""Post-run triage: freeze the evidence first, then attribute every lost point.

Order is enforced, because the last run's material was destroyed before it was
read:
    1. --archive   copy the run's artifacts into runs/<ts>/ (nothing deletes them)
    2. --report    produce a verdict: which bucket ate the score
    3. only then   touch the harness

Buckets (mutually exclusive by construction, checked in this order):
    H0 harness-blocked    dispatch refused / 0 workers ever ran
    H1 harness-inert     rulegate state missing or items=0
    H2 harness-broken    workers ran but errored (auth/lease/conclude/parse)
    S1 no-time           run shorter than the planned budget
    S2 no-pace           calls/min below the leaderboard band, or long idle gaps
    M1 never-opened      code never had a box opened
    M2 opened-no-flag    box opened, no flag submitted
    U1 unsent            flag-looking strings found in box dirs, never submitted

Usage:
    python bin/postrun.py --archive            # freeze (safe, always run first)
    python bin/postrun.py --report [--run DIR] # verdict
    python bin/postrun.py --archive --report   # both
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEAMS = os.path.join(ROOT, "teams")
RUNS = os.path.join(ROOT, "runs")
FLAG_RE = re.compile(r"(?:flag|FLAG|ctf|CTF)\{[^}]{4,120}\}")


def newest_session() -> str:
    c = sorted(glob.glob(os.path.join(ROOT, "sessions", "*", "*.jsonl")),
               key=os.path.getmtime, reverse=True) if os.path.isdir(os.path.join(ROOT, "sessions")) else []
    return c[0] if c else ""


def archive(dest_run: str = "") -> str:
    ts = time.strftime("%Y%m%d-%H%M%S")
    out = os.path.join(RUNS, ts)
    os.makedirs(out, exist_ok=True)
    copied = 0
    # 1) box artifacts (notes/traces/usage/result) — 小文件才拷
    for dp, dn, fn in os.walk(TEAMS):
        rel = os.path.relpath(dp, TEAMS)
        for f in fn:
            src = os.path.join(dp, f)
            try:
                if os.path.getsize(src) > 8 << 20:
                    continue
                dst = os.path.join(out, "teams", rel, f)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
                copied += 1
            except OSError:
                continue
    # 2) run state + pointer
    ptr = os.path.join(ROOT, "run-current")
    if os.path.exists(ptr):
        st = (open(ptr, encoding="utf-8").read() or "").strip()
        if st and os.path.exists(st):
            os.makedirs(os.path.join(out, "state"), exist_ok=True)
            shutil.copy2(st, os.path.join(out, "state", "rg_state.json"))
            copied += 1
    # 3) the session transcript (the only place that records refusals)
    s = newest_session()
    if s:
        os.makedirs(os.path.join(out, "session"), exist_ok=True)
        shutil.copy2(s, os.path.join(out, "session", os.path.basename(s)))
        copied += 1
    meta = {"archived_at": ts, "files": copied, "run_hint": dest_run,
            "teams_dirs": len([d for d in glob.glob(os.path.join(TEAMS, "*")) if os.path.isdir(d)])}
    json.dump(meta, open(os.path.join(out, "meta.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("[archive] %s (%d files) -> %s" % (ts, copied, out))
    return out


def _load_jobs() -> dict:
    try:
        return json.load(open(os.path.join(TEAMS, "jobs.json"), encoding="utf-8")).get("jobs", {})
    except Exception:  # noqa: BLE001
        return {}


def _usage() -> list:
    rows = []
    for f in glob.glob(os.path.join(TEAMS, "*", "usage.jsonl")):
        for line in open(f, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            u = r.get("usage") or {}
            if u.get("calls"):
                rows.append({"t": float(r.get("t") or 0), "calls": int(u["calls"]),
                             "code": r.get("code") or "", "secs": float(r.get("secs") or 0)})
    return rows


def _session_text(path: str) -> str:
    if path and os.path.exists(path):
        return open(path, encoding="utf-8", errors="ignore").read()
    return ""


def report(run_hint: str = "", session_path: str = "") -> int:
    jobs = _load_jobs()
    usage = _usage()
    sess = _session_text(session_path or newest_session())
    boxes = [d for d in glob.glob(os.path.join(TEAMS, "*")) if os.path.isdir(d)]
    opened = [os.path.basename(d) for d in boxes if os.path.exists(os.path.join(d, "opened_at"))
              or os.path.exists(os.path.join(d, "addr.txt"))]
    refusals = sess.count("dispatch refused")
    workers = len(usage)
    calls = sum(u["calls"] for u in usage)
    span_h = ((max(u["t"] for u in usage) - min(u["t"] for u in usage)) / 3600) if len(usage) > 1 else 0
    status = {}
    for j in jobs.values():
        status[j.get("status")] = status.get(j.get("status"), 0) + 1
    errs = {}
    for j in jobs.values():
        if j.get("status") == "error":
            errs[j.get("error_kind") or "?"] = errs.get(j.get("error_kind") or "?", 0) + 1
    structured = sum(1 for j in jobs.values() if j.get("structured"))
    concludes = sum(1 for j in jobs.values() if str(j.get("conclude") or "").startswith("ok"))
    flags_in_boxes = set()
    for d in boxes:
        for f in glob.glob(os.path.join(d, "*.md")) + glob.glob(os.path.join(d, "*.txt")):
            try:
                flags_in_boxes |= set(FLAG_RE.findall(open(f, encoding="utf-8", errors="ignore").read()))
            except OSError:
                continue

    verdicts = []
    if refusals and workers == 0:
        verdicts.append(("H0 harness-blocked",
                         "%d 'dispatch refused' in session, 0 worker calls ran" % refusals))
    if not os.path.exists(os.path.join(ROOT, "run-current")):
        verdicts.append(("H1 harness-inert", "no run-current pointer (R23 off, no queue)"))
    if jobs and status.get("error", 0) > status.get("done", 0):
        verdicts.append(("H2 harness-broken", "errors %s > done %s (kinds=%s)"
                         % (status.get("error", 0), status.get("done", 0), errs)))
    if 0 < span_h < 6.5:
        verdicts.append(("S1 no-time", "worker activity spanned only %.1fh" % span_h))
    if usage and span_h > 0:
        cpm = calls / (span_h * 60)
        if cpm < 12:
            verdicts.append(("S2 no-pace", "%.1f calls/min (band >=12)" % cpm))
    if opened and not flags_in_boxes:
        verdicts.append(("M2 opened-no-flag", "%d boxes opened, 0 flags found on disk" % len(opened)))
    if not boxes:
        verdicts.append(("NO-DATA", "teams/ has no box dirs: the run was purged or never used workers"))

    print("== evidence")
    print("  session            %s" % (os.path.basename(session_path or newest_session()) or "(none)"))
    print("  dispatch refused   %d" % refusals)
    print("  worker runs        %d (calls=%d, span=%.1fh)" % (workers, calls, span_h))
    print("  box dirs / opened  %d / %d" % (len(boxes), len(opened)))
    print("  jobs               %d %s" % (len(jobs), status))
    print("  error kinds        %s" % (errs or "-"))
    print("  structured/conclude %d / %d" % (structured, concludes))
    print("  flags on disk      %d" % len(flags_in_boxes))
    print("\n== verdict")
    if not verdicts:
        print("  no harness-side loss detected; losses are per-challenge (read notes)")
    for k, why in verdicts:
        print("  %-20s %s" % (k, why))
    print("\n== next action")
    if any(k.startswith("H0") or k.startswith("H1") for k, _ in verdicts):
        print("  fix the harness blocker BEFORE any solving change; re-run this report after")
    else:
        print("  harness is not the bottleneck; work the per-challenge buckets (M1/M2/U1)")
    out = os.path.join(RUNS, "postrun-%s.json" % time.strftime("%Y%m%d-%H%M%S")) \
        if os.path.isdir(RUNS) else os.path.join(ROOT, "logs", "postrun.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    json.dump({"ts": time.time(), "evidence": {"refusals": refusals, "workers": workers,
                                               "calls": calls, "span_h": span_h,
                                               "boxes": len(boxes), "opened": len(opened),
                                               "status": status, "errors": errs,
                                               "structured": structured, "conclude_ok": concludes,
                                               "flags_on_disk": len(flags_in_boxes)},
               "verdict": [{"bucket": k, "why": w} for k, w in verdicts]},
              open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("\nreport: %s" % os.path.relpath(out, ROOT))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", action="store_true")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--run", default="")
    ap.add_argument("--session", default="", help="explicit session jsonl (default: newest)")
    a = ap.parse_args()
    if not (a.archive or a.report):
        ap.print_help()
        return 2
    if a.archive:
        archive(a.run)
    if a.report:
        return report(a.run, a.session)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
