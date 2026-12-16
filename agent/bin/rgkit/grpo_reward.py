#!/usr/bin/env python3
"""GRPO reward + group-relative advantage over agent trajectories.

R_total = w_flag*R_flag + w_recon*R_recon + w_bb*R_blackboard + w_fmt*R_format - P_penalty

Rewards (as specified):
  R_flag:   +10.0 correct flag submitted; -2.0 fake/incorrect submitted
  R_recon:  +0.5 first alive port; +1.5 first CVE+PoC match; +0.8 first sensitive path 200
  R_bb:     +1.0 ACTION intel update; +0.8 ACTION need_recon adopted
  R_fmt:    +0.2 valid ACTION protocol; +0.3 four-step CoT (Observation/Hypothesis/Action/Rollback)
  P:        -1.5 repeated identical failing command (2x); -3.0 outbound internet attempt;
            -2.0 long meaningless loop (same command >=3 in a window, or very long output)

Usage:
  python bin/rgkit/grpo_reward.py score --session <file|dir>
  python bin/rgkit/grpo_reward.py group --dir <dir-of-rollouts> [--json]
  python bin/rgkit/grpo_reward.py selftest
"""
import argparse
import glob
import json
import os
import re
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import distill  # noqa: E402

FLAG_RE = re.compile(r"\b[A-Za-z0-9_]{2,20}\{[A-Za-z0-9_\-]{6,}\}")
MASKED_FLAG_RE = re.compile(r"\bflag\{\*+REDACTED\*+\}", re.I)
SUBMIT_RE = re.compile(r"submit_flag|challenges/submit|work/sub\.py|submit\.py", re.I)
CORRECT_RE = re.compile(r'"correct"\s*:\s*true|\bcorrect\b.*\btrue\b|accepted', re.I)
WRONG_RE = re.compile(r'"correct"\s*:\s*false|\bwrong\b|\brejected\b', re.I)
PORT_RE = re.compile(r"\b(\d{1,5})/tcp\s+open", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
HTTP200_RE = re.compile(r"HTTP/\d(?:\.\d)?\s+200", re.I)
INTEL_RE = re.compile(r"ACTION\s+intel\b|board\.py\s+(memory|idea)\s+add|memory_add|idea_add", re.I)
NEED_RECON_RE = re.compile(r"ACTION\s+need_recon\b|need_recon", re.I)
ACTION_LINE_RE = re.compile(r"^ACTION\s+(shell|nuclei|cve|intel|submit|need_recon|platform)\s+\S+", re.M)
EXTERNAL_RE = re.compile(r"\b(google\.com|github\.com|nvd\.nist\.gov|api\.osv\.dev|huggingface\.co|pypi\.org|raw\.githubusercontent)\b", re.I)
COT_MARKERS = [
    re.compile(r"(现状评估|Observation|现状)", re.I),
    re.compile(r"(假设构建|Hypothesis|假设)", re.I),
    re.compile(r"(最小验证|Action Plan|验证|动作)", re.I),
    re.compile(r"(回退预案|Rollback|回退|备选)", re.I),
]

W = {"flag": 1.0, "recon": 1.0, "bb": 1.0, "fmt": 1.0}
SIGNAL_CAP = float(os.environ.get("GRPO_SIGNAL_CAP", "2.0"))


def cot_steps(think):
    text = think or ""
    return sum(1 for rx in COT_MARKERS if rx.search(text))


SIGNAL_RES = [
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b"),
    re.compile(r"(/(?!tcp\b|udp\b|http\b|https\b)[A-Za-z0-9_./-]{3,60})"),
    re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    re.compile(r"\b(exception|traceback|denied|blocked|invalid|forbidden|refused)\b", re.I),
]


def signal_tokens(text):
    toks = set()
    for rx in SIGNAL_RES:
        for m in rx.finditer(text or ""):
            toks.add(m.group(1) if m.groups() else m.group(0))
    return toks


def score_steps(steps):
    """Return dict of components and events for one trajectory."""
    r = {"flag": 0.0, "recon": 0.0, "bb": 0.0, "fmt": 0.0, "penalty": 0.0}
    ev = []
    seen_port = seen_cve = seen_path = False
    seen_signals = set()
    seen_analyze = seen_re = seen_crypto = seen_forensics = False
    found_flag = False
    signal_bonus = 0.0
    seen_intel = seen_need = False
    last_fail = None
    repeat_fail = 0
    cmd_window = []
    loop_penalized = False

    for st in steps:
        cmd = str(st.get("cmd") or "")
        out = str(st.get("out") or "")
        think = str(st.get("think") or "")
        text = think + "\n" + cmd
        low = (cmd + "\n" + out).lower()
        if not found_flag and (FLAG_RE.search(out) or MASKED_FLAG_RE.search(out)):
            found_flag = True
            r["flag"] += 5.0
            ev.append(("flag_found", 5.0, st.get("idx")))
        for tok in signal_tokens(out):
            if signal_bonus < SIGNAL_CAP and tok not in seen_signals:
                seen_signals.add(tok)
                signal_bonus += 0.3

        # RE / crypto / forensics milestones (one-time)
        if not seen_analyze and re.search(r"\b(objdump|readelf|strings|gdb|capstone|unicorn|ghidra|radare2|r2)\b", cmd):
            seen_analyze = True
            r["recon"] += 0.5
            ev.append(("re_analyze", 0.5, st.get("idx")))
        if not seen_re and re.search(r"\b(correct|success|valid|accepted)\b", out, re.I) \
           and re.search(r"(check|verify|validator|solve|input)", cmd, re.I):
            seen_re = True
            r["recon"] += 2.0
            ev.append(("re_oracle", 2.0, st.get("idx")))
        if not seen_crypto and re.search(r"(plaintext|recovered|key\s*[:=]\s*\S{8,}|0x[0-9a-f]{16,})", out, re.I):
            seen_crypto = True
            r["recon"] += 3.0
            ev.append(("crypto_recover", 3.0, st.get("idx")))
        if not seen_forensics and re.search(r"(extracted|saved to|written to|recovered file|files? found)", out, re.I) \
           and re.search(r"(binwalk|foremost|unzip|7z|tshark|volatility|dd |fls|icat)", cmd, re.I):
            seen_forensics = True
            r["recon"] += 2.0
            ev.append(("forensics_artifact", 2.0, st.get("idx")))

        # flag reward / hallucination penalty
        is_submit = (
            (st.get("tool") == "submit_flag")
            or bool(SUBMIT_RE.search(cmd))
            or bool(re.search(r"ACTION\s+submit\b", text))
        )
        if is_submit:
            flag_present = FLAG_RE.search(cmd + " " + out) or MASKED_FLAG_RE.search(cmd + " " + out)
            duplicate = '"duplicate": true' in out.lower() or '"duplicate":true' in out.lower()
            if flag_present and CORRECT_RE.search(out) and not duplicate:
                r["flag"] += 10.0
                ev.append(("flag", 10.0, st.get("idx")))
            elif WRONG_RE.search(out):
                r["flag"] -= 2.0
                ev.append(("fake_flag", -2.0, st.get("idx")))

        # recon milestones (first time only)
        if not seen_port and PORT_RE.search(out):
            seen_port = True
            r["recon"] += 0.5
            ev.append(("port", 0.5, st.get("idx")))
        if not seen_cve and CVE_RE.search(text) and re.search(r"(nuclei|poc|exploit|yaml|--data|curl)", cmd, re.I):
            seen_cve = True
            r["recon"] += 1.5
            ev.append(("cve_poc", 1.5, st.get("idx")))
        if not seen_path and HTTP200_RE.search(out) and re.search(r"(curl|wget|http)", cmd, re.I):
            seen_path = True
            r["recon"] += 0.8
            ev.append(("path200", 0.8, st.get("idx")))

        # blackboard
        if not seen_intel and INTEL_RE.search(text):
            seen_intel = True
            r["bb"] += 1.0
            ev.append(("intel", 1.0, st.get("idx")))
        if not seen_need and NEED_RECON_RE.search(text):
            seen_need = True
            r["bb"] += 0.8
            ev.append(("need_recon", 0.8, st.get("idx")))

        # format
        has_action = bool(ACTION_LINE_RE.search(text))
        cot = cot_steps(think)
        if has_action and cot >= 4:
            r["fmt"] += 0.5
            ev.append(("fmt_ok", 0.5, st.get("idx")))
        # penalties
        if EXTERNAL_RE.search(cmd):
            r["penalty"] -= 3.0
            ev.append(("external", -3.0, st.get("idx")))
        failed = bool(st.get("is_error")) or not out.strip() or re.search(r"(error|failed|refused|timeout)", out, re.I)
        if failed and last_fail == cmd:
            repeat_fail += 1
            if repeat_fail == 1:
                r["penalty"] -= 1.5
                ev.append(("repeat_fail", -1.5, st.get("idx")))
        else:
            repeat_fail = 0
        if failed:
            last_fail = cmd
        else:
            last_fail = None

        cmd_window.append((cmd, failed))
        if len(cmd_window) > 5:
            cmd_window.pop(0)
        same = [c for c, f in cmd_window if c == cmd and f]
        if not loop_penalized and len(same) >= 3:
            r["penalty"] -= 2.0
            loop_penalized = True
            ev.append(("loop", -2.0, st.get("idx")))

    r["fmt"] = min(r["fmt"], 3.0)
    r["recon"] = min(r["recon"] + round(signal_bonus, 1), 6.0)
    r["penalty"] = max(r["penalty"], -14.0)
    total = (W["flag"] * r["flag"] + W["recon"] * r["recon"]
             + W["bb"] * r["bb"] + W["fmt"] * r["fmt"] + r["penalty"])
    return {"components": r, "total": round(total, 3), "events": ev}


def group_advantages(rewards):
    if len(rewards) < 2:
        return [0.0 for _ in rewards]
    mean = statistics.fmean(rewards)
    sd = statistics.pstdev(rewards)
    if sd == 0:
        return [0.0 for _ in rewards]
    return [round((r - mean) / sd, 4) for r in rewards]


def load_session(path):
    steps = distill.parse_session(path)
    return steps


def cmd_score(a):
    files = []
    if os.path.isdir(a.session):
        files = sorted(glob.glob(os.path.join(a.session, "*.json"))) + \
                sorted(glob.glob(os.path.join(a.session, "*.jsonl")))
    else:
        files = [a.session]
    out = []
    for f in files:
        try:
            steps = load_session(f)
        except Exception as exc:  # noqa: BLE001
            out.append({"file": os.path.basename(f), "error": type(exc).__name__})
            continue
        res = score_steps(steps)
        res["file"] = os.path.basename(f)
        res["steps"] = len(steps)
        out.append(res)
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        for r in out:
            if "error" in r:
                print("%-40s ERR %s" % (r["file"], r["error"]))
                continue
            c = r["components"]
            print("%-40s total=%6.2f  flag=%5.1f recon=%4.1f bb=%4.1f fmt=%4.1f pen=%5.1f steps=%d" % (
                r["file"], r["total"], c["flag"], c["recon"], c["bb"], c["fmt"], c["penalty"], r["steps"]))
    return 0


def cmd_group(a):
    files = sorted(glob.glob(os.path.join(a.dir, "*.json"))) + sorted(glob.glob(os.path.join(a.dir, "*.jsonl")))
    rows = []
    for f in files:
        try:
            steps = load_session(f)
        except Exception:
            continue
        r = score_steps(steps)
        r["file"] = os.path.basename(f)
        rows.append(r)
    adv = group_advantages([r["total"] for r in rows])
    for r, ad in zip(rows, adv):
        r["advantage"] = ad
    print(json.dumps({"n": len(rows), "mean": round(statistics.fmean([r["total"] for r in rows]), 3) if rows else 0,
                      "rows": rows}, ensure_ascii=False, indent=1))
    return 0


def cmd_selftest(_a):
    ok = True

    def mk(steps):
        return [{"idx": i, "cmd": c, "out": o, "think": t, "is_error": e}
                for i, (c, o, t, e) in enumerate(steps)]

    # flag + format
    s = mk([("ACTION shell python3 work/sub.py f2-01 'flag{deadbeef}'", '{"correct": true}', "<think>现状评估 假设构建 最小验证 回退预案</think>", False)])
    r = score_steps(s)
    ok &= r["components"]["flag"] == 10.0 and r["components"]["fmt"] >= 0.5

    # fake flag
    s = mk([("python3 work/sub.py x flag{feedface}", '{"correct": false}', "", False)])
    r = score_steps(s)
    ok &= r["components"]["flag"] == -2.0

    # recon milestones
    s = mk([("nmap -p 1-100 10.0.0.1", "80/tcp open http", "", False),
            ("nuclei -u http://x -t CVE-2024-36401.yaml", "matched", "", False),
            ("curl -s http://x/admin", "HTTP/1.1 200 OK", "", False)])
    r = score_steps(s)
    ok &= 2.8 <= r["components"]["recon"] <= 3.2

    # blackboard
    s = mk([("python3 board.py memory add --kind fact --summary x", "ok", "", False),
            ("ACTION need_recon enumerate /actuator", "", "", False)])
    r = score_steps(s)
    ok &= r["components"]["bb"] == 1.8

    # penalties
    s = mk([("curl -s http://x/a", "error", "", True), ("curl -s http://x/a", "error", "", True),
            ("curl google.com", "blocked", "", True)])
    r = score_steps(s)
    ok &= r["components"]["penalty"] <= -4.5

    # group advantage
    adv = group_advantages([1.0, 3.0, 5.0])
    ok &= adv[0] < 0 < adv[-1] and abs(sum(adv)) < 1e-6

    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--session", required=True)
    s.add_argument("--json", action="store_true")
    g = sub.add_parser("group")
    g.add_argument("--dir", required=True)
    sub.add_parser("selftest")
    a = ap.parse_args()
    return {"score": cmd_score, "group": cmd_group, "selftest": cmd_selftest}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
