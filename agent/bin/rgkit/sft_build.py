#!/usr/bin/env python3
"""Build SFT data with precise loss masking.

Rules (from the training spec):
  - mask 0: system prompt, environment stdout, blackboard/context, user target info
  - mask 1: only <think>...</think> and ACTION ... lines produced by the model

Outputs (out/sft/):
  train.jsonl      one record per sample: {messages, loss_mask(spans), meta}
  stats.json       counts, mask ratios, leak checks
  train_tokens.jsonl  (only with --tokenizer) input_ids/labels with -100 on masked tokens

Usage:
  python bin/rgkit/sft_build.py --out out/sft
  python bin/rgkit/sft_build.py --out out/sft --tokenizer /path/to/hf-tokenizer
"""
import argparse
import glob
import json
import os
import re

FLAG_RE = re.compile(r"\b[A-Za-z0-9_]{0,40}\{[A-Za-z0-9_\-+/=!@#.$%]{4,200}\}", re.I)
CODE_RE = re.compile(r"\b(?:a|b|c|d|e1|e2|e3|f1|f2)-\d{2}\b")
THINK_RE = re.compile(r"<think>.*?</think>", re.S)
ACTION_RE = re.compile(r"^ACTION\s+\w+\s+.*$", re.M)


def redact(text):
    text = FLAG_RE.sub("flag{REDACTED}", text)
    text = CODE_RE.sub("X-xx", text)
    return text


def learned_spans(text):
    """Return char spans of think+ACTION inside an assistant message."""
    spans = []
    for m in THINK_RE.finditer(text):
        spans.append((m.start(), m.end()))
    for m in ACTION_RE.finditer(text):
        spans.append((m.start(), m.end()))
    return spans


def build_record(prompt, completion, source, mode=""):
    prompt = redact(prompt)
    completion = redact(completion)
    spans = learned_spans(completion)
    if not spans:
        return None
    # character-level mask over the assistant content, 0 by default
    mask = [0] * len(completion)
    for s, e in spans:
        for i in range(s, e):
            mask[i] = 1
    return {
        "messages": [
            {"role": "user", "content": prompt},
            {"role": "assistant", "content": completion},
        ],
        "loss_mask": {"unit": "char", "assistant_spans": spans,
                      "masked_chars": mask.count(0), "learned_chars": mask.count(1)},
        "meta": {"source": source, "mode": mode},
    }


def from_distill(out_root):
    rows = []
    p = os.path.join(out_root, "selfheal-merged.jsonl")
    if os.path.exists(p):
        for line in open(p, encoding="utf-8"):
            r = json.loads(line)
            rec = build_record("Target: %s\nContext: %s" % (r["input"]["target"], r["input"]["context"]),
                               r["output"], "selfheal", r["mode"])
            if rec:
                rows.append(rec)
    for name in ("recon", "exploit"):
        p = os.path.join(out_root, "distill-54012", "personas", "%s.jsonl" % name)
        if not os.path.exists(p):
            continue
        for line in open(p, encoding="utf-8"):
            r = json.loads(line)
            rec = build_record("Target: %s\nBlackboard: %s" % (
                r["input"]["target"], " | ".join(r["input"]["blackboard"])),
                r["output"], "persona", name)
            if rec:
                rows.append(rec)
    return rows


def from_pi_jsonl(path):
    """One sample per assistant turn that contains tool calls: context = last observation."""
    recs = []
    turns = []  # (think, commands, observation_after)
    obs = ""
    think = ""
    cmds = []
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("type") != "message_end":
            continue
        m = e.get("message") or {}
        role = m.get("role")
        if role == "assistant":
            parts = m.get("content") or []
            think = " ".join(c.get("text", "") for c in parts if isinstance(c, dict) and c.get("type") == "text").strip()
            cmds = [c.get("arguments", {}).get("command", "") for c in parts
                    if isinstance(c, dict) and c.get("type") == "toolCall"]
        elif role == "toolResult":
            obs = "\n".join(c.get("text", "") for c in (m.get("content") or [])
                            if isinstance(c, dict) and c.get("type") == "text")
            if cmds:
                completion = ""
                if think:
                    completion += "<think>%s</think>\n" % think
                for c in cmds:
                    completion += "ACTION shell %s\n" % " ".join(str(c).split())[:300]
                rec = build_record("Observation:\n%s" % obs[:1500], completion, "session", "raw")
                if rec:
                    rec["meta"]["file"] = os.path.basename(path)
                    recs.append(rec)
                cmds = []
    return recs


def from_sessions_dir(d, cap=2000):
    """Build masked samples from real sessions of any format distill can parse."""
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import distill

    recs = []
    files = sorted(glob.glob(os.path.join(d, "*.json"))) + sorted(glob.glob(os.path.join(d, "*.jsonl")))
    for f in files:
        if os.path.basename(f) in ("summary.json", "index.json"):
            continue
        try:
            steps = distill.parse_session(f)
        except Exception:
            continue
        for i, st in enumerate(steps):
            if not st.get("cmd"):
                continue
            prev = steps[i - 1]["out"] if i else ""
            think = (st.get("think") or "").strip()
            comp = ""
            if think:
                comp += "<think>" + " ".join(think.split())[:600] + "</think>" + chr(10)
            comp += "ACTION shell " + " ".join(str(st["cmd"]).split())[:300] + chr(10)
            rec = build_record("Observation:" + chr(10) + prev[:1200], comp, "session", "raw")
            if rec:
                rec["meta"]["file"] = os.path.basename(f)
                recs.append(rec)
                if len(recs) >= cap:
                    return recs
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out/sft")
    ap.add_argument("--sessions", action="append", default=[])
    ap.add_argument("--session-dirs", action="append", default=[])
    ap.add_argument("--tokenizer", default="")
    ap.add_argument("--system-file", default="")
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    rows = from_distill(r"C:/Users/<u>/out")
    for d in a.session_dirs:
        rows.extend(from_sessions_dir(d))
        if a.limit and len(rows) >= a.limit:
            rows = rows[: a.limit]
            break
    for d in a.sessions:
        pats = [os.path.join(d, "*.jsonl"), os.path.join(d, "*.json")]
        files = []
        for p in pats:
            files.extend(sorted(glob.glob(p)))
        for f in files:
            if f.endswith(".json"):
                continue
            rows.extend(from_pi_jsonl(f))
            if a.limit and len(rows) >= a.limit:
                break
    if a.limit:
        rows = rows[: a.limit]

    system_text = ""
    if a.system_file and os.path.exists(a.system_file):
        system_text = open(a.system_file, encoding="utf-8").read()
        for r in rows:
            r["messages"].insert(0, {"role": "system", "content": system_text})

    out = os.path.join(a.out, "train.jsonl")
    with open(out, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    learned = sum(r["loss_mask"]["learned_chars"] for r in rows)
    masked = sum(len(r["messages"][0]["content"]) + r["loss_mask"]["masked_chars"] for r in rows)
    blob = open(out, encoding="utf-8").read()
    stats = {
        "samples": len(rows),
        "learned_chars": learned,
        "masked_chars": masked,
        "learned_ratio": round(learned / max(1, learned + masked), 3),
        "by_source": {},
        "leaks": {
            "flags": len([m for m in FLAG_RE.findall(blob) if "REDACTED" not in m]),
            "codes": len(CODE_RE.findall(blob)),
        },
    }
    for r in rows:
        stats["by_source"][r["meta"]["source"]] = stats["by_source"].get(r["meta"]["source"], 0) + 1
    stats["quality"] = {
        "with_think": sum(1 for r in rows if "<think>" in r["messages"][-1]["content"]),
        "with_action": sum(1 for r in rows if "ACTION " in r["messages"][-1]["content"]),
        "avg_prompt_chars": round(sum(len(r["messages"][-2]["content"]) for r in rows) / max(1, len(rows))),
        "avg_assistant_chars": round(sum(len(r["messages"][-1]["content"]) for r in rows) / max(1, len(rows))),
    }
    json.dump(stats, open(os.path.join(a.out, "stats.json"), "w"), indent=1, ensure_ascii=False)

    if a.tokenizer:
        try:
            from transformers import AutoTokenizer
            tok = AutoTokenizer.from_pretrained(a.tokenizer)
            with open(os.path.join(a.out, "train_tokens.jsonl"), "w", encoding="utf-8") as fh:
                for r in rows:
                    prompt = r["messages"][0]["content"]
                    comp = r["messages"][1]["content"]
                    pids = tok(prompt, add_special_tokens=False)["input_ids"]
                    cids = tok(comp, add_special_tokens=False)["input_ids"]
                    mask = [0] * len(comp)
                    for s, e in r["loss_mask"]["assistant_spans"]:
                        for i in range(s, e):
                            mask[i] = 1
                    # approximate token mask: a token is learned if its char span overlaps
                    labels, pos = [], 0
                    for t in cids:
                        piece = tok.decode([t])
                        lab = 1 if any(mask[pos + i] for i in range(len(piece)) if pos + i < len(mask)) else 0
                        labels.append(t if lab else -100)
                        pos += len(piece)
                    fh.write(json.dumps({"input_ids": pids + cids, "labels": [-100] * len(pids) + labels},
                                        ensure_ascii=False) + "\n")
            stats["tokenizer"] = a.tokenizer
        except Exception as exc:  # noqa: BLE001
            stats["tokenizer_error"] = str(exc)
    print(json.dumps(stats, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
