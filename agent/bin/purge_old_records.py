"""Purge previous-run records: exploit scripts, notes and answer material.

Why: cleanroom-guard cannot reliably stop a session from reading
`~/.pi/agent/teams/<code>/` (it is also the *current* box dir, so the
"current box only" allowlist lets it through). A run's own scripts and notes
therefore become reusable tooling for the next run, and the only durable fix is
to not keep them.

Policy
  delete : files under teams/ older than the cutoff, except live job state
           run24b/  (previous harness)
           run25a/  (previous analysis, except the two policy docs)
           workspace .pi-board/board.json (prevent stale facts crossing tasks/runs)
           evaluation session transcripts that carry flags
  keep   : bin/ extensions/ skills/ agents/ docs  (tooling, not records)
  record : one line per file in logs/purged-<ts>.jsonl: path, size, sha256[:16],
           mtime. No content is kept, so nothing is recoverable from the manifest.

Usage
  python bin/purge_old_records.py                 # dry-run, prints the plan
  python bin/purge_old_records.py --apply         # delete
  python bin/purge_old_records.py --apply --cutoff "2026-11-26 00:00"
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

KEEP_NAMES = {"jobs.json", "jobs.lock"}
KEEP_DOCS = {"RULES.md", "RETRO.md"}
SKIP_DIRS = {"bin", "extensions", "skills", "skills_parked", "agents", "docs",
             "node_modules", "people", "logs", "__pycache__"}


def sha16(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return "-"
    return h.hexdigest()[:16]


INCLUDE_SESSIONS = False


def _extra_board_files():
    """Workspace-level boards and box selection outside ROOT/teams."""
    roots = [ROOT, os.getcwd()]
    for name in ("TBENCH_WORK_DIR", "PI_WORK_DIR", "PI_CODING_AGENT_DIR"):
        v = (os.environ.get(name) or "").strip()
        if v:
            roots.append(v)
    if os.path.isdir("/work"):
        roots.append("/work")
    out = []
    seen = set()

    def add(p):
        try:
            rp = os.path.realpath(p)
        except OSError:
            return
        if rp not in seen and os.path.isfile(rp):
            seen.add(rp)
            out.append((rp, "board"))

    env_board = (os.environ.get("PI_BOARD_DIR") or "").strip()
    if env_board:
        p = env_board if env_board.lower().endswith(".json") else os.path.join(env_board, "board.json")
        add(p)
    for r in roots:
        add(os.path.join(r, ".pi-board", "board.json"))
        add(os.path.join(r, ".current-box"))
        tdir = os.path.join(r, "teams")
        if os.path.isdir(tdir):
            for name in os.listdir(tdir):
                add(os.path.join(tdir, name, ".pi-board", "board.json"))
    return out


def collect(cutoff: float, live_after: float = 0.0):
    plan = []
    skipped_live = collect.skipped_live = []
    seen_paths = set()

    def _add_record(p, st, kind):
        rp = os.path.realpath(p)
        if rp in seen_paths:
            return
        seen_paths.add(rp)
        plan.append((p, st.st_size, st.st_mtime, kind))

    teams = os.path.join(ROOT, "teams")
    if os.path.isdir(teams):
        for dp, dn, fn in os.walk(teams):
            dn[:] = [d for d in dn if d not in SKIP_DIRS]
            for f in fn:
                if f in KEEP_NAMES:
                    continue
                p = os.path.join(dp, f)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    _add_record(p, st, "teams")
    for name in ("run24b", "run25a"):
        base = os.path.join(ROOT, name)
        if not os.path.isdir(base):
            continue
        for dp, dn, fn in os.walk(base):
            for f in fn:
                if name == "run25a" and f in KEEP_DOCS:
                    continue
                p = os.path.join(dp, f)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                _add_record(p, st, name)
    # evaluation session transcripts: 默认**不删**（复盘唯一凭据），显式 opt-in
    session_roots = [] if not INCLUDE_SESSIONS else [
        os.path.join(ROOT, "sessions"),
        os.path.join(os.path.dirname(ROOT), "sessions"),
        "/d/pi/agent/sessions",
    ]
    for p, kind in _extra_board_files():
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_mtime < cutoff:
            _add_record(p, st, kind)
    for sess_root in session_roots:
        if not os.path.isdir(sess_root):
            continue
        for dp, dn, fn in os.walk(sess_root):
            for f in fn:
                if not f.endswith(".jsonl"):
                    continue
                p = os.path.join(dp, f)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if st.st_mtime < cutoff:
                    if st.st_mtime >= live_after:
                        skipped_live.append(p)   # the session still being written
                        continue
                    _add_record(p, st, "session")
    return plan


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--cutoff", default="2026-11-26 00:00",
                    help="'now' or 'YYYY-mm-dd HH:MM'")
    ap.add_argument("--live-grace", type=float, default=900.0,
                    help="never touch session files modified in the last N seconds")
    ap.add_argument("--manifest", default="")
    ap.add_argument("--include-sessions", action="store_true",
                    help="also delete session transcripts (they carry flags; audit trail)")
    a = ap.parse_args()

    if a.cutoff == "now":
        cutoff = time.time()
    else:
        cutoff = time.mktime(dt.datetime.strptime(a.cutoff, "%Y-%m-%d %H:%M").timetuple())
    live_after = time.time() - a.live_grace
    plan = collect(cutoff, live_after)
    by = {}
    for p, size, mt, kind in plan:
        d = by.setdefault(kind, [0, 0])
        d[0] += 1
        d[1] += size
    total = sum(s for _, s, _, _ in plan)
    print("cutoff %s | files %d | %.1f MB" % (a.cutoff, len(plan), total / 1e6))
    for k, (n, s) in sorted(by.items()):
        print("  %-8s %5d files %9.1f MB" % (k, n, s / 1e6))
    if getattr(collect, "skipped_live", None):
        print("  (skipped %d live session file(s) still being written)"
              % len(collect.skipped_live))

    if not a.apply:
        for p, size, mt, kind in plan[:12]:
            print("  would delete  %-8s %8.1f KB  %s" % (
                kind, size / 1024, os.path.relpath(p, ROOT)))
        print("\ndry-run only; add --apply to delete")
        return 0

    ts = time.strftime("%Y%m%d-%H%M%S")
    out = a.manifest or os.path.join(ROOT, "logs", "purged-%s.jsonl" % ts)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    gone = 0
    freed = 0
    with open(out, "w", encoding="utf-8") as mf:
        for p, size, mt, kind in plan:
            rec = {"path": os.path.relpath(p, ROOT) if p.startswith(ROOT) else p,
                   "kind": kind, "size": size, "sha256_16": sha16(p),
                   "mtime": dt.datetime.fromtimestamp(mt).isoformat(timespec="seconds")}
            try:
                os.remove(p)
                gone += 1
                freed += size
            except OSError as exc:
                rec["error"] = str(exc)[:80]
            mf.write(json.dumps(rec, ensure_ascii=False) + "\n")

    # drop empty dirs left behind
    for base in ("teams", "run24b", "run25a"):
        b = os.path.join(ROOT, base)
        if not os.path.isdir(b):
            continue
        for dp, dn, fn in os.walk(b, topdown=False):
            if dp == b:
                continue
            try:
                if not os.listdir(dp):
                    os.rmdir(dp)
            except OSError:
                pass

    print("\ndeleted %d files, %.1f MB freed" % (gone, freed / 1e6))
    print("manifest: %s (hashes only, no content)" % os.path.relpath(out, ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
