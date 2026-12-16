"""Analyse downloaded LLM sessions of a run: roles, tools, errors, loops, submissions.

    python bin/analyze_sessions.py --dir logs/sessions/54012
"""
from __future__ import annotations

import argparse
import collections
import glob
import json
import os
import re

SUB = re.compile(r"verdict[\"']?\s*[:=]\s*[\"']?(correct|wrong|duplicate|no_instance)")
ERR = re.compile(r"(error|failed|timeout|timed out|refused|denied|traceback|exception)", re.I)


def load(d):
    out = []
    for p in glob.glob(os.path.join(d, "s[0-9]*.json")):
        try:
            j = json.load(open(p, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        out.append((int(os.path.basename(p)[1:-5]), j))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--top", type=int, default=8)
    a = ap.parse_args()

    sessions = load(a.dir)
    tools = collections.Counter()
    tool_err = collections.Counter()
    err_text = collections.Counter()
    cmd_hash = collections.Counter()
    sessions_with_error = 0
    totals = collections.Counter()
    per = []

    for sid, j in sessions:
        meta = j.get("meta") or {}
        sess = meta.get("session") or {}
        title = (sess.get("title") or "")[:120]
        n_tool = n_err = 0
        toks = collections.Counter()
        verdicts = collections.Counter()
        for step in j.get("events") or []:
            u = step.get("usage") or {}
            for k in ("input", "output", "cache_read", "reasoning"):
                toks[k] += int(u.get(k) or 0)
            for it in step.get("items") or []:
                kind = it.get("kind")
                if kind == "tool_call":
                    name = it.get("name") or "?"
                    tools[name] += 1
                    n_tool += 1
                    args = it.get("args")
                    if isinstance(args, dict):
                        s = json.dumps(args, ensure_ascii=False)
                        if name == "bash":
                            cmd = str(args.get("command") or "")[:400]
                            cmd_hash[re.sub(r"\s+", " ", cmd).strip()[:200]] += 1
                    elif isinstance(args, str):
                        s = args
                    else:
                        s = ""
                elif kind == "tool_result":
                    txt0 = (it.get("text") or "")
                    if txt0 and ERR.search(txt0[:400]) and not it.get("is_error"):
                        n_err += 1
                        tool_err[it.get("name") or "?"] += 1
                        err_text[re.sub(r"\d+", "N", txt0[:110])] += 1
                    if it.get("is_error"):
                        n_err += 1
                        name = it.get("name") or "?"
                        tool_err[name] += 1
                        txt = (it.get("text") or "")[:160]
                        if txt:
                            err_text[re.sub(r"\d+", "N", txt)[:120]] += 1
                else:
                    s = it.get("text") or ""
                if isinstance(s, str) and s:
                    for m in SUB.finditer(s):
                        verdicts[m.group(1)] += 1
        if n_err:
            sessions_with_error += 1
        totals["tool_calls"] += n_tool
        totals["errors"] += n_err
        totals["input"] += toks["input"]
        totals["output"] += toks["output"]
        per.append({"sid": sid, "title": title, "tools": n_tool, "errors": n_err,
                    "in": toks["input"], "out": toks["output"],
                    "closed": sess.get("closed_reason"),
                    "verdicts": dict(verdicts)})

    print("sessions=%d  tool_calls=%d  errors=%d (%.1f%% of calls in %d sessions)"
          % (len(sessions), totals["tool_calls"], totals["errors"],
             100.0 * totals["errors"] / max(1, totals["tool_calls"]), sessions_with_error))
    print("tokens: input=%d output=%d" % (totals["input"], totals["output"]))
    print("\ntools:", tools.most_common(a.top))
    print("errors by tool:", tool_err.most_common(a.top))
    print("\ntop error texts:")
    for t, n in err_text.most_common(6):
        print("  %3d  %s" % (n, t))
    print("\nmost repeated commands (possible loops):")
    for c, n in cmd_hash.most_common(6):
        if n > 3:
            print("  %3d  %s" % (n, c[:140]))
    verd = collections.Counter()
    for p in per:
        for k, v in p["verdicts"].items():
            verd[k] += v
    print("\nsubmit verdicts seen in transcripts:", dict(verd))
    closed = collections.Counter(p["closed"] for p in per)
    print("session closed_reason:", dict(closed))
    big = sorted(per, key=lambda p: -(p["in"] + p["out"]))[:5]
    print("top-5 sessions hold %.0f%% of tokens" % (100.0 * sum(b["in"] + b["out"] for b in big)
                                                    / max(1, totals["input"] + totals["output"])))
    per.sort(key=lambda p: -p["errors"])
    print("\nworst sessions by tool errors:")
    for p in per[:5]:
        print("  sid=%s err=%d tools=%d closed=%s  %s" % (p["sid"], p["errors"], p["tools"],
                                                          p["closed"], p["title"][:70]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
