#!/usr/bin/env python3
"""GRPO rollout helper: group real sessions, or generate perturbed prompt groups.

Commands:
  group   --sessions DIR [--size 8] [--out out/grpo]   # score + group advantages
  perturb --template FILE --n 8 [--out out/grpo]       # randomised prompt variants

Group output (groups.jsonl):
  {"task": "...", "size": 8, "rewards": [...], "advantages": [...],
   "rows": [{"file": "...", "total": 1.2, "components": {...}}]}

Perturb output (prompts.jsonl):
  {"prompt": "...", "seed": 3, "vars": {"PORT": "...", ...}}
"""
import argparse
import glob
import json
import os
import random
import re
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import grpo_reward as G  # noqa: E402

PORTS = ["80", "8080", "8443", "3000", "5000", "9090", "18080"]
WORDLISTS = [
    "/opt/wordlists/directoryDicts/common.txt",
    "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
    "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt",
]
CHAINS = ["CommonsCollections6", "CommonsCollections7", "CommonsBeanutils1"]
ROOTS = ["/api", "/system/api", "/gateway/api", "/v1"]


def task_key(path):
    name = os.path.basename(path)
    m = re.match(r"([a-z]+)__(.+?)__\d{8}", name)
    if m:
        return "%s/%s" % (m.group(1), m.group(2))
    return name


def cmd_group(a):
    files = sorted(glob.glob(os.path.join(a.sessions, "*.json"))) + \
            sorted(glob.glob(os.path.join(a.sessions, "*.jsonl")))
    scored = []
    for f in files:
        try:
            steps = G.load_session(f)
        except Exception:
            continue
        r = G.score_steps(steps)
        r["file"] = os.path.basename(f)
        r["task"] = task_key(f)
        scored.append(r)
    by_task = {}
    for r in scored:
        by_task.setdefault(r["task"], []).append(r)

    os.makedirs(a.out, exist_ok=True)
    out_path = os.path.join(a.out, "groups.jsonl")
    train_path = os.path.join(a.out, "groups_train.jsonl")
    kept = dropped = 0
    train_fh = open(train_path, "w", encoding="utf-8")
    groups = []
    with open(out_path, "w", encoding="utf-8") as fh:
        for task, rows in by_task.items():
            random.Random(a.seed).shuffle(rows)
            for i in range(0, len(rows), a.size):
                chunk = rows[i:i + a.size]
                if len(chunk) < 2:
                    continue
                adv = G.group_advantages([x["total"] for x in chunk])
                rec = {
                    "task": task,
                    "size": len(chunk),
                    "rewards": [x["total"] for x in chunk],
                    "advantages": adv,
                    "rows": [{"file": x["file"], "total": x["total"], "components": x["components"]} for x in chunk],
                }
                sd = statistics.pstdev(rec["rewards"])
                rec["stdev"] = round(sd, 3)
                if sd >= a.min_stdev or a.keep_flat:
                    groups.append(rec)
                    train_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    kept += 1
                else:
                    dropped += 1
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    train_fh.close()
    sds = [statistics.pstdev(g["rewards"]) for g in groups if len(g["rewards"]) > 1]
    print(json.dumps({
        "tasks": len(by_task),
        "groups": len(groups),
        "mean_group_stdev": round(statistics.fmean(sds), 3) if sds else 0,
        "groups_with_signal": sum(1 for s in sds if s > 0),
        "kept_for_training": kept,
        "dropped_flat_groups": dropped,
        "signal_cap": G.SIGNAL_CAP,
        "out": out_path,
        "train_out": train_path,
    }, indent=1))
    return 0


def cmd_perturb(a):
    base = open(a.template, encoding="utf-8").read()
    os.makedirs(a.out, exist_ok=True)
    out = os.path.join(a.out, "prompts.jsonl")
    rng = random.Random(a.seed)
    with open(out, "w", encoding="utf-8") as fh:
        for i in range(a.n):
            vars_ = {
                "PORT": rng.choice(PORTS),
                "WORDLIST": rng.choice(WORDLISTS),
                "CHAIN": rng.choice(CHAINS),
                "ROOT": rng.choice(ROOTS),
            }
            text = base
            for k, v in vars_.items():
                text = text.replace("<%s>" % k, v)
            fh.write(json.dumps({"prompt": text, "seed": i, "vars": vars_}, ensure_ascii=False) + "\n")
    print(json.dumps({"prompts": a.n, "out": out}, indent=1))
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("group")
    g.add_argument("--sessions", required=True)
    g.add_argument("--size", type=int, default=8)
    g.add_argument("--seed", type=int, default=13)
    g.add_argument("--out", default="out/grpo")
    g.add_argument("--min-stdev", type=float, default=0.05)
    g.add_argument("--keep-flat", action="store_true")
    p = sub.add_parser("perturb")
    p.add_argument("--template", required=True)
    p.add_argument("--n", type=int, default=8)
    p.add_argument("--seed", type=int, default=13)
    p.add_argument("--out", default="out/grpo")
    a = ap.parse_args()
    return {"group": cmd_group, "perturb": cmd_perturb}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
