#!/usr/bin/env python3
"""rgkit.retro - turn a run's state into the two documents that matter.

`retro`   : RETRO-<run>.md  (what happened, what was violated, what to do first next time)
`doctor`  : one command that proves the toolkit is healthy before a run starts

Both read the rulegate state (bin/rulegate) so the numbers are not retyped by hand.

Usage
    python bin/rgkit.py retro  --state <run>/rg_state.json --out <run>/RETRO.md
    python bin/rgkit.py doctor --state <run>/rg_state.json
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

BIN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BIN)


def _load(state):
    with open(state, encoding="utf-8") as f:
        return json.load(f)


def _ts(t):
    return time.strftime("%H:%M:%S", time.localtime(t)) if t else "-"


def retro(state_path, out_path):
    st = _load(state_path)
    items = st.get("items") or {}
    boxes = st.get("boxes") or {}
    verdicts = st.get("verdicts") or {}
    ledger = st.get("ledger") or []
    done = [k for k, v in items.items() if v.get("done")]
    got = sum(int(v.get("got") or 0) for v in items.values())
    total = sum(int(v.get("total") or 0) for v in items.values())
    unopened = [k for k, v in items.items() if not v.get("done")
                and not int(v.get("attempts") or 0)]
    partial = [k for k, v in items.items()
               if not v.get("done") and 0 < int(v.get("got") or 0) < int(v.get("total") or 0)]
    dup_prims, longest = [], {"item": "-", "idle_s": 0}
    for k, b in boxes.items():
        hist = [h.get("new", "") for h in (b.get("prim_hist") or [])]
        for p in set(hist):
            if hist.count(p) > 1:
                dup_prims.append("%s: %s" % (k, p[:50]))
        idle = (b.get("opened_at") and (b.get("last_new") or b.get("opened_at"))
                - b.get("opened_at")) or 0
        if idle > longest["idle_s"]:
            longest = {"item": k, "idle_s": int(idle)}
    wrong = [r for r in ledger if r.get("verdict") == "wrong" or r.get("correct") is False]
    state_err = [r for r in ledger if r.get("verdict") == "state_error"]
    rows = []
    for k, v in sorted(items.items()):
        b = boxes.get(k) or {}
        rows.append("| %s | %s/%s | %s | %s | %s | %s |" % (
            k, v.get("got", 0), v.get("total", 0),
            int(v.get("attempts") or 0),
            b.get("close_kind") or ("open" if b.get("status") == "open" else "-"),
            (b.get("parked_reason") or "-")[:40],
            (verdicts.get(k) or {}).get("kind", "-")))
    # 成本（字段对齐平台 model-usage）
    cost = {}
    try:
        cost = __import__("rgkit.evidence", fromlist=["x"]).cost(os.path.dirname(
            os.path.abspath(state_path)))
    except Exception:
        cost = {}
    # ---- 归因：一次就对（模型） vs 协议救回（harness）
    attr = {}
    _subs = os.path.join(os.path.dirname(os.path.abspath(state_path)), "submissions.jsonl")
    if os.path.exists(_subs):
        _seen = {}
        _nok = _nresc = _nbad = _ptot = 0
        for _line in open(_subs, encoding="utf-8"):
            if not _line.strip():
                continue
            _r = json.loads(_line)
            _k = (_r.get("code"), _r.get("flag"))
            _aw = int(_r.get("awarded") or 0)
            if _k not in _seen:
                _seen[_k] = bool(_r.get("correct"))
            if _r.get("correct"):
                _nok += 1
                _ptot += _aw
                if _seen[_k] is False:
                    _nresc += _aw
            else:
                _nbad += 1
        attr = {"points": _ptot, "rescued": _nresc, "first_try": _ptot - _nresc,
                "wrong": _nbad, "subs": _nok + _nbad,
                "model_share": round(100.0 * (_ptot - _nresc) / _ptot, 1) if _ptot else 0}
    first15 = []
    for k in (unopened or [x for x in items if not items[x].get("done")])[:5]:
        first15.append("open %s -> dispatch a worker -> wait >=90s -> probe -> classify" % k)
    md = ["# RETRO %s" % os.path.basename(os.path.dirname(state_path) or "run"),
          "",
          "| metric | value |", "|---|---|",
          "| done | %d/%d |" % (len(done), len(items)),
          "| answers | %d/%d |" % (got, total),
          "| attempts (sum) | %d |" % sum(int(v.get("attempts") or 0) for v in items.values()),
          "| parked | %d |" % len([b for b in boxes.values() if b.get("close_kind") == "rotate"]),
          "| env-fail | %d |" % len([b for b in boxes.values() if b.get("close_kind") == "env-fail"]),
          "| wrong submissions | %d |" % len(wrong),
          "| state_error (must retry) | %d |" % len(state_err)]
    if attr:
        md += ["| points: first-try (model) | %d (%.1f%%) |" % (
                   attr["first_try"], attr["model_share"]),
               "| points: rescued by protocol | %d |" % attr["rescued"],
               "| wrong submissions | %d/%d |" % (attr["wrong"], attr["subs"])]
    if cost.get("grand_total"):
        md += ["| tokens (in+out+cache) | %d |" % cost["grand_total"],
               "| tokens per flag | %s |" % cost.get("per_flag"),
               "| cache_read share | %.0f%% |" % (
                   100 * cost["total"]["cache_read"] / max(1, cost["grand_total"]))]
    md += [
          "",
          "## per item", "", "| item | answers | tries | closed | parked reason | verdict |",
          "|---|---|---|---|---|---|"] + rows + [
          "", "## violations (self-check, code-verified)", "",
          "- never opened: %d%s" % (len(unopened), (" -> " + ",".join(unopened[:12])) if unopened else ""),
          "- partially solved and not documented: %d%s" % (
              len([k for k in partial if k not in verdicts]),
              (" -> " + ",".join([k for k in partial if k not in verdicts][:12]))
              if [k for k in partial if k not in verdicts] else ""),
          "- duplicate primitives: %d%s" % (len(dup_prims),
                                            (" -> " + "; ".join(dup_prims[:5])) if dup_prims else ""),
          "- longest single-sitting idle: %s %ss" % (longest["item"], longest["idle_s"]),
          "",
          "## first 15 minutes of the next run", ""] + \
         ["%d. %s" % (i + 1, s) for i, s in enumerate(first15 or ["nothing left: everything "
                                                                  "was attempted"])]
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    return "RETRO written to %s (%d items, %d answered)" % (out_path, len(items), got)


def doctor(state_path=None, workdir=None):
    """Prove the toolkit works before spending a run on it."""
    checks = []

    def chk(name, fn):
        try:
            out = fn()
            checks.append((name, True, str(out)[:200]))
        except Exception as e:  # noqa: BLE001
            checks.append((name, False, "%s: %s" % (type(e).__name__, e)))

    chk("rulegate selftest", lambda: subprocess.run(
        [sys.executable, os.path.join(BIN, "rulegate", "selftest.py")],
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    ).stdout.strip().splitlines()[-1])
    chk("fgs selftest", lambda: subprocess.run(
        [sys.executable, os.path.join(BIN, "rgkit", "fgs_selftest.py")],
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    ).stdout.strip().splitlines()[-1])
    chk("envcheck", lambda: __import__("rgkit.envcheck", fromlist=["x"]).run().splitlines()[1])
    if workdir and os.path.exists(os.path.join(workdir, "fgs.jsonl")):
        chk("fgs graph", lambda: json.dumps(__import__("rgkit.fgs", fromlist=["x"])
                                            .FGS(os.path.join(workdir, "fgs.jsonl")).stat(),
                                            ensure_ascii=False)[:160])
    if state_path and os.path.exists(state_path):
        chk("state readable", lambda: "%d items, %d boxes" % (
            len(_load(state_path).get("items") or {}),
            len(_load(state_path).get("boxes") or {})))
    chk("adapter shim", lambda: subprocess.run(
        [sys.executable, os.path.join(BIN, "rulegate_ctl.py"), "--adapter", "none",
         "--state", os.path.join(os.path.dirname(state_path or "."), "_doctor.json"),
         "tick"], capture_output=True, text=True, encoding="utf-8",
        errors="replace").stdout.strip())
    if workdir and os.path.isdir(os.path.join(workdir, "items")):
        chk("evidence layout", lambda: "%d item dirs" % len(
            os.listdir(os.path.join(workdir, "items"))))
        chk("flag scan", lambda: "%d flag-like strings" % len(
            __import__("rgkit.evidence", fromlist=["x"]).scan(workdir)))
    ok = all(c[1] for c in checks)
    lines = ["%s doctor" % ("PASS" if ok else "FAIL")]
    for name, good, detail in checks:
        lines.append("  %-18s %s  %s" % (name, "ok  " if good else "FAIL", detail))
    return "\n".join(lines)


if __name__ == "__main__":
    a = sys.argv[1:]
    if a and a[0] == "doctor":
        print(doctor(a[1] if len(a) > 1 else None, a[2] if len(a) > 2 else None))
    else:
        print(retro(a[0], a[1] if len(a) > 1 else "RETRO.md"))
