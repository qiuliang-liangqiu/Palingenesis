#!/usr/bin/env python3
"""rgkit.evidence - one on-disk convention for answers, evidence and verdicts.

Absorbs the hand-rolled mess of every run: teams/<code>/{notes.md,result-*.md,
candidate*.txt,flag_live.txt}, work/submissions.jsonl, and the ad-hoc flag regex
(repeatedly lower-case-only, which silently dropped FLAG{...} families).

Layout (per workdir)
    items/<id>/notes.md          free-form beads:  - HH:MM [P] fact
    items/<id>/artifacts/        downloaded binaries, captures, dumps
    items/<id>/candidates.jsonl  every flag-like string + where it came from
    items/<id>/evidence.md       the live proof that a candidate is real
    ledger.jsonl                 every submission with state_before + verdict
    triage/                      rgkit triage output

Verdict vocabulary (this is what stops the "stopped container => flag wrong" bug)
    correct      platform said correct
    duplicate    already counted
    wrong        platform said false WHILE the target was available
    state_error  container stopped / 409 / 503 / timeout  -> retry, never "wrong"

Commands
    init   --workdir W --items items.json
    add    --workdir W --item ID --flag 'flag{...}' --source 'GET /x -> /challenge/flag1.txt'
    log    --workdir W --item ID --flag '...' --verdict wrong|correct|duplicate|state_error --evidence '...'
    scan   --workdir W            # flag-like strings in every file, deduped vs ledger
    fresh  --workdir W --max-age 1800
    show   --workdir W --item ID
"""
from __future__ import annotations

import json
import os
import re
import time

FLAG_RE = re.compile(r"(?i)\b(?:flag|htb|gctc|gctf|ctf|dc|ictf|picoctf|DUCTF|uiuctf)\{[^}]{1,200}\}")
SKIP_EXT = {".exe", ".zip", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".bin",
            ".so", ".dll", ".pyc", ".db", ".sqlite", ".gz", ".7z", ".tar"}


def _now():
    return time.time()


def _ts(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t if t is not None else _now()))


def item_dir(workdir, item):
    d = os.path.join(workdir, "items", item)
    os.makedirs(os.path.join(d, "artifacts"), exist_ok=True)
    notes = os.path.join(d, "notes.md")
    if not os.path.exists(notes):
        with open(notes, "w", encoding="utf-8") as f:
            f.write("# %s\n\n" % item)
    return d


def init(workdir, items_path=None, items=None):
    os.makedirs(workdir, exist_ok=True)
    if items_path and os.path.exists(items_path):
        with open(items_path, encoding="utf-8") as f:
            data = json.load(f)
        items = data.get("items") if isinstance(data, dict) else data
    made = []
    for it in items or []:
        iid = it["id"] if isinstance(it, dict) else str(it)
        item_dir(workdir, iid)
        made.append(iid)
    for name in ("ledger.jsonl",):
        p = os.path.join(workdir, name)
        if not os.path.exists(p):
            open(p, "w", encoding="utf-8").close()
    return "initialised %d items under %s" % (len(made), os.path.join(workdir, "items"))


def add(workdir, item, flag, source="", evidence="", confidence="medium"):
    d = item_dir(workdir, item)
    rec = {"t": _now(), "at": _ts(), "flag": flag, "source": source,
           "evidence": evidence, "confidence": confidence}
    with open(os.path.join(d, "candidates.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    if evidence:
        with open(os.path.join(d, "evidence.md"), "a", encoding="utf-8") as f:
            f.write("## %s  %s\n- source: %s\n- proof: %s\n\n"
                    % (_ts(), flag, source, evidence))
    return "candidate recorded for %s (%s)" % (item, confidence)


def log(workdir, item, flag, verdict, evidence="", state_before="", usage=None):
    if verdict not in ("correct", "duplicate", "wrong", "state_error"):
        raise SystemExit("verdict must be correct|duplicate|wrong|state_error")
    p = os.path.join(workdir, "ledger.jsonl")
    rec = {"t": _now(), "at": _ts(), "item": item, "flag": flag,
           "verdict": verdict, "state_before": state_before,
           "evidence": evidence[:400]}
    if usage:
        # 与平台 /llm/model-usage 同名的字段，便于交叉校验
        rec["usage"] = {k: int(usage.get(k) or 0) for k in
                        ("calls", "input", "output", "cache_read", "cache_write",
                         "reasoning")}
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    warn = ""
    if verdict == "wrong" and state_before and state_before != "available":
        warn = ("  WARNING: state_before=%r -> this must be logged as state_error, "
                "not wrong (a stopped target always answers false)" % state_before)
    return "logged %s %s %s%s" % (item, flag[:60], verdict, warn)


def cost(workdir):
    """按 item / 总计统计 token 成本（字段名对齐平台 model-usage）。"""
    lp = os.path.join(workdir, "ledger.jsonl")
    if not os.path.exists(lp):
        return {"error": "no ledger.jsonl"}
    keys = ("calls", "input", "output", "cache_read", "cache_write", "reasoning")
    tot = {k: 0 for k in keys}
    per = {}
    flags = {}
    for line in open(lp, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        u = r.get("usage") or {}
        if not u:
            continue
        for k in keys:
            tot[k] += int(u.get(k) or 0)
        d = per.setdefault(r["item"], {k: 0 for k in keys})
        for k in keys:
            d[k] += int(u.get(k) or 0)
        if r.get("verdict") in ("correct", "duplicate"):
            flags[r["item"]] = flags.get(r["item"], 0) + 1
    # 平台 /llm/model-usage 的 total = cache_read + input + output + reasoning
    grand = (tot["input"] + tot["output"] + tot["cache_read"] + tot["cache_write"]
             + tot["reasoning"])
    nflags = sum(flags.values())
    rows = []
    for it, d in sorted(per.items(), key=lambda kv: -(kv[1]["input"] + kv[1]["output"]
                                                     + kv[1]["cache_read"])):
        c = d["input"] + d["output"] + d["cache_read"] + d["cache_write"] + d["reasoning"]
        rows.append({"item": it, "flags": flags.get(it, 0), "tokens": c,
                     "per_flag": (c // flags[it]) if flags.get(it) else None})
    return {"total": tot, "grand_total": grand, "flags": nflags,
            "per_flag": (grand // nflags) if nflags else None,
            "items": rows}


def _iter_files(workdir):
    for root, dirs, files in os.walk(workdir):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "node_modules")]
        for fn in files:
            if os.path.splitext(fn)[1].lower() in SKIP_EXT:
                continue
            yield os.path.join(root, fn)


def scan(workdir, item=None):
    roots = [item_dir(workdir, item)] if item else [workdir]
    known = set()
    lp = os.path.join(workdir, "ledger.jsonl")
    if os.path.exists(lp):
        for line in open(lp, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("verdict") in ("correct", "duplicate"):
                known.add(r["flag"])
    hits = {}
    for root in roots:
        for path in _iter_files(root):
            try:
                if os.path.getsize(path) > 4_000_000:
                    continue
                txt = open(path, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            for m in FLAG_RE.findall(txt):
                hits.setdefault(m, set()).add(os.path.relpath(path, workdir))
    rows = [{"flag": k, "where": sorted(v)[:3], "already": k in known}
            for k, v in sorted(hits.items())]
    return rows


def fresh(workdir, max_age=1800, now=None):
    now = now or _now()
    stale = []
    for it in os.listdir(os.path.join(workdir, "items")) if os.path.isdir(
            os.path.join(workdir, "items")) else []:
        p = os.path.join(workdir, "items", it, "candidates.jsonl")
        if not os.path.exists(p):
            continue
        newest = 0
        for line in open(p, encoding="utf-8", errors="replace"):
            try:
                newest = max(newest, float(json.loads(line)["t"]))
            except Exception:
                pass
        if newest and now - newest > max_age:
            stale.append({"item": it, "age_s": int(now - newest)})
    return stale


def show(workdir, item):
    d = os.path.join(workdir, "items", item)
    out = {"notes": os.path.join(d, "notes.md"),
           "candidates": [], "ledger": []}
    cp = os.path.join(d, "candidates.jsonl")
    if os.path.exists(cp):
        for line in open(cp, encoding="utf-8", errors="replace"):
            try:
                out["candidates"].append(json.loads(line))
            except Exception:
                pass
    lp = os.path.join(workdir, "ledger.jsonl")
    if os.path.exists(lp):
        for line in open(lp, encoding="utf-8", errors="replace"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("item") == item:
                out["ledger"].append(r)
    return out
