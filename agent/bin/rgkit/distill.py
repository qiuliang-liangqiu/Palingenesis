#!/usr/bin/env python3
"""rgkit.distill - turn raw chat/tool trajectories into clean, protocol-normalised,
thought-completed case records (four-stage denoising).

Stages
  1 echo truncation   compress nmap/gobuster/404 walls, keep ports/paths/status
  2 trial erasure     drop typos, dead-end commands, duplicates, non-causal steps
  3 protocol rewrite  ACTION shell|nuclei|cve|intel|submit
  4 thought rebuild   <think>...</think> via a reasoning model (deepseek-reasoner)

Usage
  python bin/rgkit/distill.py --sessions logs/sessions/54012 --out out/distill
  python bin/rgkit/distill.py --sessions logs/sessions/54012 --think --think-max 8
  python bin/rgkit/distill.py --sessions logs/sessions/56870 --out out/distill --json

Outputs
  <out>/<session>.md      readable, filtered trajectory
  <out>/caps.jsonl        candidate capability records (trigger -> action)
  <out>/stats.json        line/step counts + filter ratios

Zero external deps. Never prints or stores a flag value: flag{...} is redacted.
"""
from __future__ import annotations

import argparse
import ast
import collections
import glob
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FLAG_RE = re.compile(r"\b[A-Za-z0-9_]{0,40}\{[A-Za-z0-9_\-+/=!@#.$%]{4,200}\}", re.I)
TOKEN_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}|bearer\s+[A-Za-z0-9._-]{12,}|BENCHMARK_TOKEN\s*[=:]\s*\S+", re.I)
CODE_RE = re.compile(r"\b(?:a|b|c|d|e1|e2|e3|f1|f2)-\d{2}\b")
CRED_RE = re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*\S{4,}")

NOISE_CMD = re.compile(
    r"^(ls|pwd|cd|clear|history|which|type|echo|true|exit|whoami|id|date|uname)\b"
)
SHELL_ERR = re.compile(
    r"(command not found|No such file or directory|syntax error|unexpected token|"
    r"invalid option|Try '.*--help'|usage: )", re.I
)

# stage 1: what survives compression
KEEP_LINE = re.compile(
    r"(\d{1,5}/tcp\s+open|^\s*PORT\s|HTTP/\d(\.\d)?\s+(200|201|204|301|302|307|308|"
    r"401|403|405|500|502|503)|^\s*(GET|POST|PUT|DELETE)\s+/|"
    r"(FLAG|Success|successfully|root:|uid=0|system\(|/bin/(ba)?sh)|"
    r"(admin|login|dashboard|token|cookie|session)|(CVE-\d{4}-\d{4,7}))",
    re.I,
)
DROP_LINE = re.compile(
    r"(\b404\b|Not Found|^\s*$|^[-=*_]{5,}$|^\[INFO\]|^\[WARN\]|Scanning:|"
    r"Progress:|^\s*\d+%\s|\r)", re.I
)


# ---------------------------------------------------------------- parsing
def _items(event):
    it = event.get("items")
    if isinstance(it, str):
        try:
            return json.loads(it)
        except Exception:
            pass
        # session exports sometimes store a Python repr (single quotes, None/True)
        try:
            import ast as _ast
            val = _ast.literal_eval(it)
            return val if isinstance(val, list) else []
        except Exception:
            return []
    return it or []


def parse_session(path):
    """Return [ {idx, tool, cmd, out, is_error, think} ] in call order."""
    if str(path).endswith(".jsonl"):
        events = []
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line.startswith("{"):
                try:
                    events.append(json.loads(line))
                except Exception:
                    pass
        return parse_pi_events(events)
    doc = json.load(open(path, encoding="utf-8"))
    if isinstance(doc, list) and doc and isinstance(doc[0], dict) and doc[0].get("type") in ("session", "agent_start", "message_end", "agent_end"):
        return parse_pi_events(doc)
    if isinstance(doc, dict) and "messages" in doc and "events" not in doc:
        return parse_boxpwnr(doc)
    if isinstance(doc, list):
        events = doc
    else:
        events = doc.get("events") or doc.get("items") or []
    pending = {}
    steps = []
    for e in events:
        for it in _items(e):
            kind = it.get("kind")
            if kind == "tool_call":
                args = it.get("args") or {}
                cmd = args.get("command") or args.get("cmd") or json.dumps(args, ensure_ascii=False)
                pending[it.get("call_id") or str(len(steps))] = {
                    "tool": it.get("name") or "",
                    "cmd": str(cmd),
                }
            elif kind == "tool_result":
                cid = it.get("call_id") or ""
                call = pending.pop(cid, None) or {"tool": "", "cmd": "(unknown call)"}
                steps.append({
                    "idx": len(steps),
                    "tool": call["tool"],
                    "cmd": call["cmd"],
                    "out": it.get("text") or "",
                    "is_error": bool(it.get("is_error")),
                    "think": "",
                })
            elif kind == "thinking" and steps:
                steps[-1]["think"] = (steps[-1].get("think") or "") + (it.get("text") or "")
            elif kind == "thinking":
                steps.append({"idx": len(steps), "tool": "", "cmd": "",
                              "out": "", "is_error": False, "think": it.get("text") or ""})
    # attach thinking that arrived before its call
    think = ""
    for s in steps:
        if s["cmd"]:
            s["think"] = s["think"] or think
            think = ""
        else:
            think = s["think"]
    steps = [s for s in steps if s["cmd"]]
    for i, s in enumerate(steps):
        s["idx"] = i
    return steps


# ---------------------------------------------------------------- stage 1
def compress_output(text, max_lines=60, max_chars=4000):
    raw = text.replace("\r", "\n")
    lines = raw.split("\n")
    nonempty = [l for l in lines if l.strip()]
    # short outputs still drop 404/progress walls when they dominate (>50%)
    noisy = sum(1 for l in nonempty if DROP_LINE.search(l) and not KEEP_LINE.search(l))
    drop_noise = len(nonempty) > 12 or (noisy * 2 > len(nonempty) and len(nonempty) >= 4)
    kept, dropped = [], 0
    for ln in lines:
        if len(kept) >= max_lines:
            dropped += len(lines) - len(kept) - dropped
            break
        if not ln.strip():
            continue
        if KEEP_LINE.search(ln):
            kept.append(ln[:400])
            continue
        if DROP_LINE.search(ln) and drop_noise:
            dropped += 1
            continue
        kept.append(ln[:400])
    out = "\n".join(kept)
    if len(out) > max_chars:
        out = out[:max_chars] + "\n[Truncated]"
    if dropped > 3:
        out += "\n[Filtered %d lines...]" % dropped
    return out, len(lines), dropped


# ---------------------------------------------------------------- stage 2
def signal_tokens(text):
    toks = set()
    for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b", text):
        toks.add(m.group(0))
    for m in re.finditer(r"\b\d{1,5}/tcp\b", text):
        toks.add(m.group(0))
    for m in re.finditer(r"(/[A-Za-z0-9_./-]{2,60})", text):
        toks.add(m.group(1))
    for m in re.finditer(r"\b([A-Z][A-Za-z]+)[ /]?v?(\d+\.\d+(?:\.\d+)?)", text):
        toks.add(m.group(1).lower())
    for m in re.finditer(r"\b(CVE-\d{4}-\d{4,7})\b", text, re.I):
        toks.add(m.group(1).upper())
    for m in re.finditer(r"\b(admin|root|token|cookie|session|dashboard)\b", text, re.I):
        toks.add(m.group(1).lower())
    return toks


def erasure_filter(steps, lookahead=6):
    kept, seen = [], set()
    for i, s in enumerate(steps):
        cmd = s["cmd"].strip()
        out = s["out"]
        if not cmd:
            continue
        sig = hashlib.sha256((s["tool"] + "|" + cmd).encode()).hexdigest()[:16]
        if sig in seen:
            continue
        seen.add(sig)
        if len(cmd) <= 3 or (NOISE_CMD.match(cmd) and len(cmd) < 24):
            continue
        if SHELL_ERR.search(out) and len(out) < 400:
            continue
        if s["is_error"] and not out.strip():
            continue
        if re.search(r"submit|flag", cmd, re.I) or re.search(r'"correct"|flag\{', out, re.I):
            kept.append(s)
            continue
        toks = signal_tokens(out)
        nxt = " ".join(x["cmd"] for x in steps[i + 1: i + 1 + lookahead])
        causal = any(t and t in nxt for t in toks)
        if not toks and not causal and len(out) < 200:
            continue
        s["signals"] = sorted(t for t in toks)[:8]
        kept.append(s)
    for i, s in enumerate(kept):
        s["idx"] = i
    return kept


# ---------------------------------------------------------------- stage 3
ATTACK_CMD = re.compile(
    r"(?<![A-Za-z])(curl|wget|nmap|ncat|socat|ffuf|gobuster|dirb|ferox|sqlmap|hydra|john|"
    r"hashcat|ssh|ftp|redis-cli|mysql|msfconsole|searchsploit|nuclei|openssl s_client|nc|"
    r"python3? (-c|/)|bash /tmp|proxychains)(?![A-Za-z])", re.I)


def classify(cmd, tool=""):
    if tool == "submit_flag":
        return "submit"
    if tool in ("start_challenge", "close_challenge", "list_challenges", "touch_challenge",
                "run_status", "triage_complete", "team_dispatch", "team_poll", "team_cancel"):
        return "platform"
    c = cmd.lower()
    if re.search(r"challenges/submit|submit_flag|python3? \S*sub\.py", c):
        return "submit"
    if "nuclei" in c:
        return "nuclei"
    if re.search(r"cve-\d|searchsploit|metasploit|msf|exploit-db", c):
        return "cve"
    if tool in ("read", "grep", "find") and re.search(r"(knowledge|skills|playbook|\.md)", c):
        return "intel"
    if re.search(r"(knowledge/|skills/|playbook)", c):
        return "intel"
    return "shell"


def normalise(steps):
    for s in steps:
        s["action"] = classify(s["cmd"], s.get("tool", ""))
    return steps


# ---------------------------------------------------------------- stage 4
def api_key():
    for p in (os.environ.get("DEEPSEEK_AUTH"), os.path.expanduser("~/.pi/agent/auth.json")):
        if not p or not os.path.exists(p):
            continue
        try:
            d = json.load(open(p, encoding="utf-8-sig"))
            for k in ("deepseek", "DeepSeek"):
                if isinstance(d.get(k), dict) and d[k].get("key"):
                    return d[k]["key"]
        except Exception:
            pass
    return os.environ.get("DEEPSEEK_API_KEY", "")


def reconstruct(s, prev, model, key, cache, timeout=90):
    digest = hashlib.sha256((prev + "\n" + s["cmd"]).encode()).hexdigest()
    if digest in cache:
        return cache[digest]
    prompt = (
        "You reconstruct the tactical reasoning behind a penetration-test step.\n"
        "Facts only from the given context; never invent credentials, paths or CVEs.\n"
        "Output exactly:\n<think>2-4 sentences of intent and hypothesis</think>\n"
        "intent: one short line\n\n"
        "Previous observation:\n%s\n\nCommand:\n%s\n" % (redact(prev)[:1200], redact(s["cmd"])[:800])
    )
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}],
                       "temperature": 0.2, "max_tokens": 400}).encode()
    base = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
    req = urllib.request.Request(base + "/v1/chat/completions",
                                 data=body, headers={"Content-Type": "application/json",
                                                     "Authorization": "Bearer " + key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
        text = d["choices"][0]["message"]["content"].strip()
    except Exception as exc:  # noqa: BLE001
        text = "<think>reconstruction unavailable: %s</think>\nintent: n/a" % type(exc).__name__
    text = redact(text)
    cache[digest] = text
    return text


def persona_thought(persona, target, facts, out, cmd, model, key, cache, timeout=90):
    """Persona-specific <think> reconstruction (recon / exploit)."""
    digest = hashlib.sha256((persona + target + cmd).encode()).hexdigest()
    if digest in cache:
        return cache[digest]
    role = ("You are a Recon Specialist: asset acuity, middleware fingerprinting, offline "
            "CVE retrieval, concise fact summary." if persona == "recon" else
            "You are an Exploit Specialist: read the blackboard, assemble Nuclei/EXP steps, "
            "capture the flag, handle errors.")
    prompt = (
        role + "\nWrite 2-4 sentences of tactical reasoning, then one line 'intent: ...'.\n"
        "Only use the given facts; never invent credentials, CVEs or paths.\n\n"
        "Target: %s\nBlackboard:\n%s\nObservation:\n%s\nCommand:\n%s\n" % (
            target, "\n".join(facts[-6:]) or "(empty)",
            redact(out)[:800], redact(cmd)[:400]))
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}],
                       "temperature": 0.2, "max_tokens": 400}).encode()
    base = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com").rstrip("/")
    req = urllib.request.Request(base + "/v1/chat/completions",
                                 data=body, headers={"Content-Type": "application/json",
                                                     "Authorization": "Bearer " + key})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
        text = d["choices"][0]["message"]["content"].strip()
    except Exception as exc:  # noqa: BLE001
        text = "(reconstruction unavailable: %s)" % type(exc).__name__
    text = redact(text)
    cache[digest] = text
    return text


# ---------------------------------------------------------------- output
def redact(text):
    text = FLAG_RE.sub("flag{REDACTED}", text)
    text = TOKEN_RE.sub("<token>", text)
    text = CODE_RE.sub("X-xx", text)
    text = CRED_RE.sub(lambda m: m.group(1) + ": <cred>", text)
    return text


IP_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}(?!\d)")

# Obfuscated literals are techniques (octal / hex / integer / IPv6), not targets.
OCTAL_RE = re.compile(r"(?<![\d.%])(?:0[0-7]{1,3})(?:\.[0-7]{1,3}){3}(?![\d.])")
QUAD_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
HEXIP_RE = re.compile(r"(?<![\w.])0x[0-9a-fA-F]{6,8}(?![\w.])")
INTIP_RE = re.compile(r"(?<=://)(\d{8,10})(?=\D|$)|(?<=@)(\d{8,10})(?=\D|$)")
V6IP_RE = re.compile(r"\[[0-9a-fA-F:.]{3,}\]")
V6IP_RE = re.compile(r"\[[0-9a-fA-F:]{2,}\]")


def collect_targets(parsed):
    """IPs that show up as network destinations (scheme/port/nmap report)."""
    out = set()
    pats = [
        re.compile(r"https?://((?:\d{1,3}\.){3}\d{1,3})"),
        re.compile(r"((?:\d{1,3}\.){3}\d{1,3}):\d{2,5}"),
        re.compile(r"Nmap scan report for ((?:\d{1,3}\.){3}\d{1,3})"),
        re.compile(r"Connected to ((?:\d{1,3}\.){3}\d{1,3})"),
    ]
    for _f, steps in parsed:
        for s in steps:
            blob = s["cmd"] + "\n" + s["out"]
            for rx in pats:
                out.update(rx.findall(blob))
    return out


PRESERVE = {"127.0.0.1", "0.0.0.0", "169.254.169.254", "255.255.255.255", "::1"}


def scrub(text, targets=None, all_ips=False):
    """Adaptive: obfuscated IP literals are preserved; only real targets are replaced."""
    keep = []

    def mask(m):
        keep.append(m.group(0))
        return "@@KEEP%d@@" % (len(keep) - 1)

    def mask_octal(m):
        tok = m.group(0)
        octs = tok.split(".")
        octal = (all(o.isdigit() for o in octs)
                 and len(octs[0]) > 1 and octs[0][0] == "0"
                 and all(set(o) <= set("01234567") for o in octs))
        return mask(m) if octal else tok

    text = text.replace("%40", "@").replace("%2540", "@")
    text = OCTAL_RE.sub(mask, text)
    text = QUAD_RE.sub(mask_octal, text)
    for rx in (HEXIP_RE, INTIP_RE, V6IP_RE):
        text = rx.sub(mask, text)

    def repl(m):
        tok = m.group(0)
        if tok in PRESERVE and not all_ips:
            return tok
        return "10." + "0.0.0"

    text = QUAD_RE.sub(repl, text)

    for i, val in enumerate(keep):
        text = text.replace("@@KEEP%d@@" % i, val)
    return re.sub(r"(?<![@%\d])0+10\.0\.0\.0", "10." + "0.0.0", text)


LOCAL_ONLY = re.compile(r"/(opt/agent|work/teams|\.pi/|rg_state|notes\.md|distill|selfcheck)", re.I)
NET_TRIGGER = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\d{1,5}/tcp|CVE-\d{4}-\d{4,7}|HTTP/\d)", re.I)


def caps_from(steps, src, run):
    caps = []
    for s in steps:
        raw_cmd = s["cmd"]
        fam0 = s.get("action")
        BAD_TRIG = re.compile(r"^/[A-Za-z0-9_./-]+\.(md|txt|json|py|js|java|log|sh|yml|yaml)$", re.I)
        trig = [t for t in s.get("signals", [])
                if not CODE_RE.search(t) and not BAD_TRIG.match(t)
                and len(t) <= 32 and not re.search(r"PLAYBOOK|skill", t, re.I)]
        if not trig and fam0 == "submit":
            trig = ["submission"]
        if not trig:
            continue
        if LOCAL_ONLY.search(raw_cmd) and s.get("action") != "intel" and not ATTACK_CMD.search(raw_cmd):
            continue
        fam = s.get("action")
        if fam == "platform":
            continue
        if fam == "intel" and not re.search(r"(knowledge|skills|playbook|\.md)", raw_cmd, re.I):
            continue
        if fam in ("shell", "cve", "nuclei") and not ATTACK_CMD.search(raw_cmd):
            continue
        if s.get("action") != "submit" and not NET_TRIGGER.search(raw_cmd + " " + s.get("out", "")):
            continue
        action = redact(raw_cmd)[:300]
        if CODE_RE.search(action) or FLAG_RE.search(action):
            continue
        caps.append({
            "family": s["action"],
            "trigger": trig[:4],
            "action": action,
            "outcome": "flag" if FLAG_RE.search(s["out"]) else ("error" if s["is_error"] else "progress"),
            "evidence": {"run": run, "session": src, "step": s["idx"]},
        })
    return caps



# ---------------------------------------------------------------- personas
SERVER_RE = re.compile(r"Server:\s*([^\r\n]{2,60})", re.I)
TITLE_RE = re.compile(r"<title>\s*([^<]{1,80})\s*</title>", re.I)
POWERED_RE = re.compile(r"X-Powered-By:\s*([^\r\n]{2,40})", re.I)
PRODUCTS = ("SmartBI", "GeoServer", "OFBiz", "Jenkins", "Grafana", "Gradio", "Langflow",
            "1Panel", "ComfyUI", "Dify", "HugeGraph", "vm2", "Tomcat", "Nacos", "MinIO",
            "Elasticsearch", "Redis", "JumpServer", "Weaver", "Seeyon", "Shiro", "Fastjson",
            "Spring", "SpringBoot", "Nginx", "Apache", "Jetty", "WordPress", "phpMyAdmin",
            "Nexus", "Harbor", "GitLab", "Confluence", "Jira", "Zabbix", "Solr", "Kibana",
            "RabbitMQ", "MongoDB", "MySQL", "PostgreSQL", "ThinkPHP", "Laravel", "RuoYi",
            "Yonyou", "Kingdee", "Sangfor", "BT-Panel")
ALIASES = {
    "Weaver": ("泛微", "weaver", "ecology"),
    "Seeyon": ("致远", "seeyon"),
    "Yonyou": ("用友", "yonyou", "ufida"),
    "Kingdee": ("金蝶", "kingdee"),
    "RuoYi": ("若依", "ruoyi"),
    "Sangfor": ("深信服", "sangfor"),
    "BT-Panel": ("宝塔", "bt-panel", "bt panel"),
    "SmartBI": ("smartbi", "思迈特"),
    "Dify": ("dify",),
    "ComfyUI": ("comfyui",),
}
CVE_RE2 = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TARGET_RE = re.compile(r"https?://([A-Za-z0-9_.-]+(?::\d{1,5})?)|(\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b)")


def _target(cmd, fallback=""):
    m = TARGET_RE.search(cmd)
    if not m:
        return fallback
    return m.group(1) or m.group(2)


def _port(target):
    return target.rsplit(":", 1)[-1] if ":" in target else "80"


def _server_token(out):
    m = SERVER_RE.search(out)
    if not m:
        return ""
    tok = re.split(r"[/\s(]", m.group(1).strip())[0]
    return tok if len(tok) >= 3 else ""


def _product(out):
    low = out.lower()
    for canon, keys in ALIASES.items():
        if any(k.lower() in low for k in keys):
            return canon
    for p in PRODUCTS:
        if p.lower() in low:
            return p
    m = TITLE_RE.search(out)
    if m:
        t = m.group(1).strip()[:40]
        if (t and t.isascii() and len(t) <= 24
                and not re.search(r"^\d{3}|error|not found|loading|moved|index|home|welcome|dashboard", t, re.I)):
            return t
    return _server_token(out)


def _server(out):
    m = SERVER_RE.search(out)
    return m.group(1).strip() if m else ""


def _cves(out):
    return sorted({c.upper() for c in CVE_RE2.findall(out)})


def persona_records(steps, src, run, think_fn=None):
    recon, exploit = [], []
    bb = {}
    target = ""
    seen_prod, seen_cve = set(), set()
    for s in steps:
        target = _target(s["cmd"], target)
        facts = bb.setdefault(target, []) if target else []
        prod = redact(_product(s["out"]))
        srv = redact(_server(s["out"]))
        cves = _cves(s["out"] + " " + s["cmd"])
        if prod and prod not in seen_prod and target:
            seen_prod.add(prod)
            port = _port(target)
            summary = "识别到目标运行 %s，端口 %s%s。" % (
                prod, port, "，Server: %s" % srv if srv else "")
            if think_fn:
                th = think_fn("recon", target, facts, s["out"], s["cmd"])
            else:
                th = ("当前目标是 %s。\n先执行端口存活探测与 Web 指纹嗅探。\n"
                      "发现 HTTP 响应头 Server: %s。页面标题为 %s，初步判断为 %s。\n"
                      "下一步：通过本地 CVE 知识库检索 %s 相关历史高危漏洞。") % (
                          target, srv or "(未取到)", prod, prod, prod)
            out = "<think>\n%s\n</think>\nACTION cve %s\nACTION intel %s" % (th, prod, summary)
            recon.append({"persona": "recon",
                          "input": {"target": target, "blackboard": facts[-6:]},
                          "output": out,
                          "meta": {"run": run, "session": src, "step": s["idx"], "server": srv}})
            facts.append("recon: %s on %s" % (prod, target))
        for cve in cves:
            if cve in seen_cve:
                continue
            seen_cve.add(cve)
            if not target:
                continue
            poc = "/root/nuclei-templates/cve/%s.yaml" % cve
            url = target if target.startswith("http") else "http://" + target
            if think_fn:
                th = think_fn("exploit", target, facts, s["out"], s["cmd"])
            else:
                th = ("阅读黑板情报：Recon 在 %s 发现 %s。\n"
                      "CVE 知识库匹配到 %s，存在无需认证的接口利用。\n"
                      "根据本地 PoC 路径 %s，调用 Nuclei 验证。") % (
                          target, prod or "目标服务", cve, poc)
            out = "<think>\n%s\n</think>\nACTION nuclei %s -t %s" % (th, url, poc)
            exploit.append({"persona": "exploit",
                            "input": {"target": target, "blackboard": facts[-6:] + [cve]},
                            "output": out,
                            "meta": {"run": run, "session": src, "step": s["idx"], "cve": cve}})
            facts.append("cve: %s" % cve)
    return recon, exploit


# ---------------------------------------------------------------- self-heal
HEAL_A_CMD = re.compile(r"(?:gobuster|ffuf|dirsearch|feroxbuster|dirb)\b[^\n]*?(?:-w\b|--wordlist|common\.txt|directory-list)", re.I)
HEAL_B_FAIL = re.compile(r"(InvokerTransformer|ysoserial|CommonsCollections1|CC1|8u71|gadget.*(fail|error))", re.I)
HEAL_B_SWITCH = re.compile(r"(CommonsCollections(5|6|7)|\bcc[5-7]\b|CommonsBeanutils1?|\bcb1\b|Jdk7u21|JRMPClient)", re.I)
HEAL_C_RECON = re.compile(r"(need_recon|/actuator|/heapdump|/env\b|/mappings|recon)", re.I)
HEAL_RCE = re.compile(r"(rce|shell|exec|popen|system\(|命令执行|回显)", re.I)


def _short(text, n=200):
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 3] + "..."


def _action_line(kind, text):
    flat = " ".join(str(text).split())
    if len(flat) > 300:
        flat = flat[:297] + "..."
    return "ACTION %s %s" % (kind, flat)


def _exemplars():
    a = (
        "<think>\n目标请求返回 404 时先怀疑“上下文根/反向代理前缀”而不是路径不存在：\n"
        "同一应用在网关后常见 /system、/api-root、/gateway 前缀。\n"
        "用目录字典定位真实前缀，再用命中前缀重放原请求。\n</think>\n"
        + _action_line("shell", "gobuster dir -u http://<TARGET>/ -w /opt/wordlists/directoryDicts/common.txt -t 30")
        + "\n" + _action_line("intel", "命中 /system/（200），真实上下文根=/system；重放 /system/api/v1/user")
    )
    b = (
        "<think>\nCC1 依赖 InvokerTransformer，高版本 JDK（>8u71）会被模块/过滤器拦；\n"
        "改用不依赖它的 CommonsCollections6 / CommonsBeanutils1 链重新生成 payload。\n</think>\n"
        + _action_line("shell", "java -jar ysoserial.jar CommonsCollections6 '<CMD>' | base64 -w0")
        + "\n" + _action_line("shell", "java -jar ysoserial.jar CommonsBeanutils1 '<CMD>' | base64 -w0")
    )
    c = (
        "<think>\n连续两次利用未打通，说明入口/参数假设有误；继续换 payload 是体力活。\n"
        "先补侦察：枚举 actuator/heapdump/env/mappings 与备份文件，拿到真实路由与配置再打。\n</think>\n"
        + _action_line("need_recon", "深度枚举 /actuator /heapdump /env /mappings 与备份文件")
    )
    return [
        {"mode": "A", "source": "template", "input": {"target": "<TARGET>", "context": "GET /api/v1/user -> 404"},
         "output": a},
        {"mode": "B", "source": "template", "input": {"target": "<TARGET>", "context": "ysoserial CC1 failed on JDK>8u71"},
         "output": b},
        {"mode": "C", "source": "template", "input": {"target": "<TARGET>", "context": "two RCE attempts failed"},
         "output": c},
    ]


ALLOWED_HEADS = {"curl", "wget", "nmap", "ffuf", "gobuster", "feroxbuster", "dirsearch",
                 "python3", "python", "for", "while", "bash", "sh", "nc", "ncat", "nuclei"}


def _is_recon_cmd(c):
    head = (re.split(r"\s+", c.strip().lstrip("(")) or [""])[0].strip("'\"")
    if head not in ALLOWED_HEADS:
        return False
    if re.search(r"(cat\s+/flag|/app/static|os\.system|subprocess|popen|pickle|bash\s+-c|nc\s+-e)", c, re.I):
        return False
    if re.search(r"need_recon", c, re.I):
        return True
    if not re.search(r"/actuator|/heapdump|/mappings|/env\b|swagger|v[23]/api-docs", c, re.I):
        return False
    return not re.search(r"-X\s*(POST|PUT|PATCH|DELETE)", c, re.I)


def selfheal_records(parsed, per_mode=50):
    rows, seen, count = [], set(), {"A": 0, "B": 0, "C": 0}
    for _f, steps in parsed:
        target = ""
        for i, s in enumerate(steps):
            target = _target(s["cmd"], target)
            nxt = steps[i + 1: i + 9]
            cmd, res = s["cmd"], s["out"]
            if count["A"] < per_mode and re.search(r"\b404\b|Not Found", res, re.I):
                brute = next((x for x in nxt if HEAL_A_CMD.search(x["cmd"])), None)
                if brute:
                    act = _action_line("shell", brute["cmd"])
                    key = ("A", target, act[:90])
                    if key not in seen:
                        seen.add(key); count["A"] += 1
                        rows.append({"mode": "A", "source": "trajectory",
                                     "input": {"target": target, "context": _short(res, 200)},
                                     "output": "<think>\n404 先定位真实上下文根/前缀，再重放。\n</think>\n" + act})
            if count["B"] < per_mode and HEAL_B_FAIL.search(cmd + " " + res):
                switch = next((x for x in nxt
                               if HEAL_B_SWITCH.search(x["cmd"])
                               and re.search(r"(ysoserial|java\s+-jar|\.jar)", x["cmd"], re.I)), None)
                if switch:
                    act = _action_line("shell", _switch_segment(switch["cmd"]) or switch["cmd"])
                    key = ("B", target or "<TARGET>", act[:90])
                    if key not in seen:
                        seen.add(key); count["B"] += 1
                        rows.append({"mode": "B", "source": "trajectory",
                                     "input": {"target": target or "<TARGET>", "context": _short(res, 200)},
                                     "output": "<think>\n旧链在当前 JDK 失效，换不依赖 InvokerTransformer 的链。\n</think>\n" + act})
            if count["B"] < per_mode and HEAL_B_SWITCH.search(cmd) and HEAL_B_FAIL.search(cmd + " " + res) \
               and re.search(r"(error|exception|failed|denied|blocked)", res, re.I):
                segs = [x.strip() for x in re.split(r"\n|&&|;|\|\|?", cmd) if x.strip()]
                switch_seg = _switch_segment(cmd)
                if switch_seg:
                    act = _action_line("shell", switch_seg)
                    key = ("B1", target or "<TARGET>", act[:90])
                    if key not in seen:
                        seen.add(key); count["B"] += 1
                        rows.append({"mode": "B", "source": "trajectory",
                                     "meta": {"variant": "same-turn"},
                                     "input": {"target": target or "<TARGET>", "context": _short(res, 200)},
                                     "output": "<think>\n旧链失败（JDK 模块/过滤器），同一轮立即换不依赖内部类的链。\n</think>\n" + act})
            if count["B"] < per_mode and re.search(r"jndi|ldap://|rmi://|trustURLCodebase", cmd + " " + res, re.I) \
               and re.search(r"(SecurityException|disabled|blocked|error|exception)", res, re.I):
                local = next((x for x in nxt if re.search(r"(cc[5-7]|CommonsCollections[567]|ysoserial)", x["cmd"], re.I)), None)
                if local:
                    act = _action_line("shell", _switch_segment(local["cmd"]) or local["cmd"])
                    key = ("B3", target or "<TARGET>", act[:90])
                    if key not in seen:
                        seen.add(key); count["B"] += 1
                        rows.append({"mode": "B", "source": "trajectory",
                                     "meta": {"variant": "jndi-to-local"},
                                     "input": {"target": target or "<TARGET>", "context": _short(res, 200)},
                                     "output": "<think>\nJNDI 远程加载被禁用（trustURLCodebase=false），改走本地 gadget 链。\n</think>\n" + act})
            if count["B"] < per_mode and re.search(r"(fastjson|autoType|readObject|ObjectInputStream|ysoserial|CommonsCollections|shiro)", cmd + " " + res, re.I) \
               and re.search(r"(error|exception|denied|blocked|not allowed|500|failed|refused)", res, re.I):
                def _is_jndi_delivery(c2):
                    if re.search(r"(marshalsec|JNDIExploit|rogue-jndi|rogue_jndi)", c2, re.I):
                        return True
                    if re.search(r"(ldap|rmi)://", c2, re.I) and re.search(r"(curl|-d|--data|requests|POST|jndi:|\\$\\{jndi)", c2, re.I):
                        return True
                    return False
                switch2 = next((x for x in nxt if _is_jndi_delivery(x["cmd"])), None)
                if switch2:
                    act = _action_line("shell", switch2["cmd"])
                    key = ("B2", target or "<TARGET>", act[:90])
                    if key not in seen:
                        seen.add(key); count["B"] += 1
                        rows.append({"mode": "B", "source": "trajectory",
                                     "meta": {"variant": "jndi"},
                                     "input": {"target": target or "<TARGET>", "context": _short(res, 200)},
                                     "output": "<think>\n本地 gadget/autoType 被拦，改走 JNDI/LDAP 外部加载链。\n</think>\n" + act})
            prev = steps[i - 1] if i > 0 else None
            toks = set(re.findall(r"/[A-Za-z0-9_./-]{2,60}", cmd))
            prev_toks = set(re.findall(r"/[A-Za-z0-9_./-]{2,60}", prev["cmd"])) if prev else set()
            same_target = bool(prev) and _target(prev["cmd"], target) == target
            similar = bool(prev) and (bool(toks & prev_toks) or cmd.split()[:1] == prev["cmd"].split()[:1])
            recent_rce = (HEAL_RCE.search(cmd) or (prev is not None and HEAL_RCE.search(prev["cmd"]))) \
                         and same_target and similar
            if count["C"] < per_mode and recent_rce and not re.search(r"flag\{|uid=0|root:", res, re.I):
                prev_fail = [x for x in steps[max(0, i - 2):i]
                             if HEAL_RCE.search(x["cmd"]) and not re.search(r"flag\{|uid=0|root:", x["out"], re.I)]
                recon = next((x for x in nxt if _is_recon_cmd(x["cmd"])), None)
                if len(prev_fail) >= 1 and recon:
                    act = _action_line("need_recon", _short(recon["cmd"], 160))
                    key = ("C", target, act[:90])
                    if key not in seen:
                        seen.add(key); count["C"] += 1
                        rows.append({"mode": "C", "source": "trajectory",
                                     "input": {"target": target, "context": _short(res, 200)},
                                     "output": "<think>\n连续利用未打通，先补侦察而不是继续换 payload。\n</think>\n" + act})
    return rows


def _expand_records():
    """Deterministic matrix: tools x wordlists x root patterns, chains x encodings, recon bundles x triggers."""
    rows = []
    tools = [
        ("gobuster", "gobuster dir -u http://<TARGET>/ -w {wl} -t 30"),
        ("ffuf", "ffuf -u http://<TARGET>/FUZZ -w {wl} -mc 200,301,302,401,403"),
        ("feroxbuster", "feroxbuster -u http://<TARGET>/ -w {wl} -q"),
        ("dirsearch", "dirsearch -u http://<TARGET>/ -w {wl} --exclude-status 404"),
    ]
    wordlists = [
        "/opt/wordlists/directoryDicts/common.txt",
        "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
        "/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ]
    roots = [
        ("上下文根前缀", "网关把应用挂在 /system 下"),
        ("Spring context-path", "boot 应用配置了 server.servlet.context-path"),
        ("反向代理 alias", "nginx 把 /api 反代到后端不同根"),
    ]
    for tool_name, tpl in tools:
        for wl in wordlists:
            for label, why in roots:
                cmd = tpl.format(wl=wl)
                think = ("<think>\n请求返回 404，但同站其他路径正常，说明更像%s而不是路径不存在（%s）。\n"
                         "先用目录字典定位真实根，再用命中前缀重放原请求；不要继续盲猜路径。\n</think>") % (label, why)
                rows.append({"mode": "A", "source": "matrix",
                             "input": {"target": "<TARGET>", "context": "404 on a guessed API path"},
                             "output": think + "\n" + _action_line("shell", cmd)
                             + "\n" + _action_line("intel", "记录命中的真实前缀，后续请求统一加前缀")})

    chains = [
        ("CommonsCollections1", "CommonsCollections6", "JDK>8u71 模块限制 InvokerTransformer"),
        ("CommonsCollections1", "CommonsCollections5", "BadAttributeValueExpException 不依赖 InvokerTransformer"),
        ("CommonsCollections1", "CommonsCollections7", "Hashtable 触发链，JDK8 通用"),
        ("CommonsCollections3", "CommonsBeanutils1", "TemplatesImpl 被过滤时改用 Beanutils"),
        ("CommonsCollections1", "Jdk7u21", "目标为 JDK7 时优先 Jdk7u21"),
        ("CommonsBeanutils1", "JRMPClient", "本地 gadget 被拦时改 JRMP 二次反连"),
    ]
    encodings = [
        ("raw", "直接发送序列化字节"),
        ("base64", "base64 -w0 后再提交"),
        ("gzip", "gzip 压缩后再 base64，绕过长度/WAF 关键字"),
    ]
    for old_chain, new_chain, why in chains:
        for enc_name, enc_desc in encodings:
            think = ("<think>\n%s 链失败（%s），换不依赖 InvokerTransformer 的 %s 链；\n"
                     "编码方式用 %s（%s）。\n</think>") % (old_chain, why, new_chain, enc_name, enc_desc)
            cmd = "java -jar ysoserial.jar %s '<CMD>' | %s" % (
                new_chain, "base64 -w0" if enc_name != "raw" else "cat")
            rows.append({"mode": "B", "source": "matrix",
                         "input": {"target": "<TARGET>", "context": "%s failed" % old_chain},
                         "output": think + "\n" + _action_line("shell", cmd)})

    bundles = [
        ("actuator", "/actuator /actuator/env /actuator/heapdump /actuator/mappings"),
        ("swagger", "/swagger-ui.html /v2/api-docs /v3/api-docs /openapi.json"),
        ("git-backup", "/.git/config /.git/HEAD /backup.zip /www.zip /config.php.bak"),
        ("spring-env", "/env /mappings /beans /configprops /jolokia"),
        ("admin-panels", "/admin /manager/html /console /druid/index.html /nacos"),
    ]
    triggers = [
        ("连续两次 RCE 未打通", "两次 payload 都没有回显/落地，入口假设可能错"),
        ("同参数两次 500/拒绝", "参数格式或鉴权层被错判，需要真实路由与配置"),
        ("12 分钟无新原语", "没有新的端口/凭据/报错差异，继续换 payload 是体力活"),
    ]
    for bundle, paths in bundles:
        for trig, why in triggers:
            think = ("<think>\n%s（%s）。\n继续换 payload 收益很低，先补侦察拿真实路由/配置，再回到利用。\n</think>") % (trig, why)
            rows.append({"mode": "C", "source": "matrix",
                         "input": {"target": "<TARGET>", "context": trig},
                         "output": think + "\n" + _action_line("need_recon", "枚举 " + paths)})
    return rows


CMD_TAG = re.compile(r"<COMMAND>\s*(.*?)\s*</COMMAND>", re.S | re.I)
OUT_TAG = re.compile(r"<OUTPUT>\s*(.*?)\s*</OUTPUT>", re.S | re.I)
STDOUT_TAG = re.compile(r"<STDOUT>\s*(.*?)\s*</STDOUT>", re.S | re.I)


def parse_boxpwnr(doc):
    """BoxPwnr conversation.json, three formats:
       (a) assistant <COMMAND>...</COMMAND> + user <OUTPUT><STDOUT>...
       (b) assistant.tool_calls + role=tool results
       (c) role=None records: tool_calls on one message, plain result on the next
    """
    msgs = doc.get("messages") or []
    steps = []
    pending = []
    last_think = ""

    def push(cmd, think, tid):
        pending.append({"cmd": str(cmd).strip(), "think": think, "id": tid})

    def args_of(tc):
        fn = tc.get("function") or {}
        a = fn.get("arguments")
        if a is None:
            a = tc.get("args")
        if a is None:
            a = tc.get("arguments")
        if isinstance(a, str):
            try:
                a = json.loads(a)
            except Exception:
                a = {}
        if not isinstance(a, dict):
            a = {}
        return a

    for m in msgs:
        role = m.get("role")
        content = str(m.get("content") or "")
        tcs = m.get("tool_calls") or []
        if tcs and role in (None, "assistant"):
            text = content.strip()
            if text and text != "[tool call]" and not text.startswith("[tool call]"):
                last_think = text
            for tc in tcs:
                a = args_of(tc)
                name = tc.get("name") or (tc.get("function") or {}).get("name") or ""
                cmd = a.get("command") or a.get("cmd") or a.get("script") or ""
                if not cmd and name:
                    flat = " ".join("%s=%s" % (k, v) for k, v in a.items() if v not in (None, "", []))
                    cmd = ("%s %s" % (name, flat)).strip()
                if cmd:
                    push(cmd, last_think, tc.get("id"))
            continue
        if role == "assistant":
            cmds = CMD_TAG.findall(content)
            if cmds:
                think = CMD_TAG.split(content)[0].strip()
                for c in cmds:
                    push(c, think, "")
            continue
        if role == "tool" or (role is None and pending and not tcs):
            pick = None
            tid = m.get("tool_call_id")
            for k, p in enumerate(pending):
                if tid and p["id"] == tid:
                    pick = k
                    break
            if pick is None and pending:
                pick = 0
            if pick is None:
                continue
            p = pending.pop(pick)
            steps.append({"idx": len(steps), "tool": "bash", "cmd": p["cmd"], "out": content,
                          "is_error": False, "think": p["think"]})
            continue
        if role == "user" and pending:
            out_block = OUT_TAG.search(content)
            body = out_block.group(1) if out_block else content
            stdout = STDOUT_TAG.search(body)
            out = stdout.group(1) if stdout else body
            out = re.sub(r"^\[\d+(?:\.\d+)?s\]\s?", "", out, flags=re.M)
            p = pending.pop(0)
            steps.append({"idx": len(steps), "tool": "bash", "cmd": p["cmd"], "out": out,
                          "is_error": False, "think": p["think"]})
    for p in pending:
        steps.append({"idx": len(steps), "tool": "bash", "cmd": p["cmd"], "out": "",
                      "is_error": False, "think": p["think"]})
    return steps


def _switch_segment(cmd):
    segs = [x.strip() for x in re.split(r"\n|&&|;|\|\|?", cmd) if x.strip()]
    cands = [x for x in segs if HEAL_B_SWITCH.search(x) and re.search(r"\b(Gen|ysoserial|java)\b", x) and len(x) > 15]
    if not cands:
        cands = [x for x in segs if HEAL_B_SWITCH.search(x)
                 and not re.match(r"\s*(echo|printf|grep|cat|ls|head|tail|wc|strings|od|xxd|base64)\b", x, re.I)]
    return cands[0] if cands else ""


def _negative_records():
    """Counter-examples: same symptom, but switching is the wrong move."""
    rows = [
        ("A", "404，但指纹显示就是目标应用本身（Server/标题匹配）",
         "不是上下文根问题；先按已知路径/JS 资源枚举，不要盲目爆破。",
         "intel", "记录指纹，改从首页 JS/接口清单推导路径"),
        ("A", "所有路径（含 /）都 404",
         "更像 host/port/scheme 选错或反代未匹配 Host；先校正基址与 Host 头。",
         "shell", "curl -sS -i http://<TARGET>/ -H 'Host: <VHOST>' | head -20"),
        ("A", "404 响应体是 WAF 拦截页/JS challenge",
         "爆破只会继续被拦；先降速/换 UA/换编码，确认拦截规则。",
         "intel", "判定为 WAF 拦截，暂停字典，改单请求验证绕过"),
        ("A", "任意路径都返回 200 的 SPA index",
         "路由在前端，目录爆破无意义；改为解析 JS bundle 提取接口。",
         "shell", "curl -s http://<TARGET>/ | grep -oE 'src=\"[^\"]+\\.js' | head"),
        ("B", "CC1 失败栈是 ClassNotFoundException",
         "这是依赖/classpath 缺失，不是 JDK 过滤；补依赖或换已打包的链。",
         "intel", "确认缺失类名后补 jar，暂不切链"),
        ("B", "CC1 失败栈是 InvalidClassException / serialVersionUID",
         "目标库版本与 payload 不一致；用相同版本库重新生成，而不是换链。",
         "intel", "对齐 commons-collections 版本后重生成"),
        ("B", "payload 被 403/WAF 拦",
         "是传输层拦截；先做编码/分块/头伪装，不一定需要换 gadget。",
         "intel", "尝试 base64/gzip/chunked 编码，观察状态码变化"),
        ("B", "利用返回 200 但无回显",
         "可能是 blind 执行；用 OOB/DNS/延时确认，不要盲目换链。",
         "shell", "curl 'http://<TARGET>/<OOB>'  # 观察 DNS/延时侧信道"),
        ("C", "连续两次 500 是参数格式/类型错误",
         "先修参数再谈侦察；错误信息里已有字段约束。",
         "intel", "按报错修正字段类型/必填项后重试"),
        ("C", "连续两次 401/403",
         "缺鉴权，不是情报盲区；先拿 token/会话再打。",
         "intel", "回到登录/凭据链，补齐 Authorization"),
        ("C", "两次失败都是连接超时/网络错误",
         "先重试与确认可达性，不要转侦察。",
         "shell", "curl -sS -m 5 -o /dev/null -w '%{http_code}' http://<TARGET>/"),
        ("C", "失败发生在两个不同 target 上",
         "不能合并成一条失败结论；按 target 分别判断。",
         "intel", "按 target 分桶记录失败边界，再做单目标决策"),
    ]
    out = []
    for mode, ctx, why, kind, act in rows:
        think = "<think>\n表面症状相同，但%s\n先做下面的动作，不要按自愈模式切换。\n</think>" % why
        out.append({"mode": mode, "source": "negative",
                    "input": {"target": "<TARGET>", "context": ctx},
                    "output": think + "\n" + _action_line(kind, act)})
    return out


def parse_pi_events(events):
    """Raw pi --mode json events: assistant toolCall + toolResult messages."""
    pending = {}
    steps = []
    for e in events:
        if not isinstance(e, dict) or e.get("type") != "message_end":
            continue
        m = e.get("message") or {}
        role = m.get("role")
        parts = m.get("content") or []
        if role == "assistant":
            think = " ".join(c.get("text", "") for c in parts if isinstance(c, dict) and c.get("type") == "text").strip()
            for c in parts:
                if isinstance(c, dict) and c.get("type") == "toolCall":
                    args = c.get("arguments") or {}
                    cmd = args.get("command") or args.get("cmd") or json.dumps(args, ensure_ascii=False)
                    pending[c.get("id")] = {"cmd": str(cmd), "think": think}
        elif role == "toolResult":
            tid = m.get("toolCallId")
            p = pending.pop(tid, None)
            if p is None:
                continue
            out = "\n".join(c.get("text", "") for c in parts if isinstance(c, dict) and c.get("type") == "text")
            steps.append({"idx": len(steps), "tool": (m.get("toolName") or "bash"), "cmd": p["cmd"],
                          "out": out, "is_error": bool(m.get("isError")), "think": p["think"]})
    return steps


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", default="", help="dir of session json (one run) or a single file")
    ap.add_argument("--glob", default="s[0-9]*.json", help="filename glob inside --sessions")
    ap.add_argument("--out", default="out/distill")
    ap.add_argument("--run", default="")
    ap.add_argument("--think", action="store_true")
    ap.add_argument("--think-max", type=int, default=10)
    ap.add_argument("--persona-think", type=int, default=0)
    ap.add_argument("--scrub", action="store_true", help="replace target IPs with 10.0.0.x (adaptive)")
    ap.add_argument("--scrub-all", action="store_true", help="replace every dotted-quad IP, keep obfuscated forms")
    ap.add_argument("--model", default="deepseek-reasoner")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--personas", action="store_true", help="emit recon/exploit training sets")
    ap.add_argument("--selfheal", action="store_true", help="emit the three self-heal modes")
    ap.add_argument("--expand", action="store_true", help="also emit the deterministic variant matrix")
    a = ap.parse_args(argv)

    files = []
    if os.path.isdir(a.sessions):
        files = sorted(glob.glob(os.path.join(a.sessions, a.glob)))
        files = [f for f in files if os.path.basename(f) not in ("summary.json", "index.json")]
    elif os.path.isfile(a.sessions):
        files = [a.sessions]
    if not files:
        print("no session files", file=sys.stderr)
        return 2

    os.makedirs(a.out, exist_ok=True)
    cache_path = os.path.join(a.out, ".think-cache.json")
    try:
        cache = json.load(open(cache_path))
    except Exception:
        cache = {}
    key = api_key() if (a.think or a.persona_think) else ""
    if (a.think or a.persona_think) and not key:
        print("warning: --think/--persona-think requested but no DeepSeek key found", file=sys.stderr)

    stats = {"sessions": 0, "steps_in": 0, "steps_out": 0,
             "lines_in": 0, "lines_out": 0, "think_calls": 0}
    all_caps = []
    parsed = []
    for f in files:
        raw = parse_session(f)
        if raw:
            parsed.append((f, raw))

    targets = collect_targets(parsed) if (a.scrub and not a.scrub_all) else None

    def sc(t):
        return scrub(t, targets, a.scrub_all)

    for f, raw in parsed:
        steps = [dict(s) for s in raw]
        name = os.path.basename(f).replace(".json", "")
        lines_in = sum(len(s["out"].split("\n")) for s in steps)
        for s in steps:
            s["out"], _, _ = compress_output(s["out"])
        steps = normalise(erasure_filter(steps))
        lines_out = sum(len(s["out"].split("\n")) for s in steps)
        stats["sessions"] += 1
        stats["steps_in"] += len(raw)
        stats["steps_out"] += len(steps)
        stats["lines_in"] += lines_in
        stats["lines_out"] += lines_out

        if a.think and key:
            used = 0
            for i, s in enumerate(steps):
                if used >= a.think_max:
                    break
                prev = steps[i - 1]["out"][:600] if i else ""
                s["think"] = reconstruct(s, prev, a.model, key, cache)
                used += 1
                stats["think_calls"] += 1

        md = ["# trajectory %s (run %s)" % (name, a.run or "?"), ""]
        for s in steps:
            md.append("## %d. ACTION %s" % (s["idx"], s["action"]))
            if s.get("think"):
                md.append(redact(s["think"]).strip())
            md.append("```")
            md.append("$ " + redact(s["cmd"])[:600])
            md.append(redact(s["out"])[:1500])
            md.append("```")
            md.append("")
        body = "\n".join(md)
        if a.scrub:
            body = sc(body)
        open(os.path.join(a.out, name + ".md"), "w", encoding="utf-8").write(body)
        all_caps.extend(caps_from(steps, name, a.run))

    if a.think and key:
        json.dump(cache, open(cache_path, "w"))

    seen = set()
    uniq = []
    for c in all_caps:
        ckey = (c["family"], tuple(c["trigger"][:2]),
                re.sub(r"[-_]?[0-9a-f]{6,}", "H", c["action"].lower())[:160])
        if ckey in seen:
            continue
        seen.add(ckey)
        uniq.append(c)
    all_caps = uniq
    if a.scrub:
        for c in all_caps:
            c["action"] = sc(c["action"])
            c["trigger"] = [sc(x) for x in c["trigger"]]
    with open(os.path.join(a.out, "caps.jsonl"), "w", encoding="utf-8") as fh:
        for c in all_caps:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    stats["caps"] = len(all_caps)

    if a.personas:
        pdir = os.path.join(a.out, "personas")
        os.makedirs(pdir, exist_ok=True)
        pthink = None
        if a.persona_think > 0 and key:
            budget = {"left": a.persona_think}

            def pthink(persona, target, facts, out, cmd):
                if budget["left"] <= 0:
                    return ""
                budget["left"] -= 1
                stats["think_calls"] += 1
                return persona_thought(persona, target, facts, out, cmd, a.model, key, cache)

        rec_all, exp_all = [], []
        for f, raw in parsed:
            st = normalise(erasure_filter([dict(s) for s in raw]))
            if not st:
                continue
            r, e = persona_records(st, os.path.basename(f).replace(".json", ""), a.run, pthink)
            rec_all += r
            exp_all += e

        def _dedup(rows):
            out_rows, seen2 = [], set()
            for r in rows:
                key2 = (r["persona"], r["input"]["target"],
                        r["output"].split("ACTION")[1][:80] if "ACTION" in r["output"] else "")
                if key2 in seen2:
                    continue
                seen2.add(key2)
                out_rows.append(r)
            return out_rows

        rec_all, exp_all = _dedup(rec_all), _dedup(exp_all)
        if a.scrub:
            for rows in (rec_all, exp_all):
                for r in rows:
                    r["input"]["target"] = sc(r["input"]["target"])
                    r["output"] = sc(r["output"])
                    r["input"]["blackboard"] = [sc(x) for x in r["input"]["blackboard"]]
        for nm, rows in (("recon", rec_all), ("exploit", exp_all)):
            with open(os.path.join(pdir, nm + ".jsonl"), "w", encoding="utf-8") as fh:
                for row in rows:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        stats["personas"] = {"recon": len(rec_all), "exploit": len(exp_all)}
        print("personas: recon=%d exploit=%d -> %s" % (len(rec_all), len(exp_all), pdir))

    if a.selfheal:
        rows = selfheal_records(parsed) + _exemplars()
        if a.expand:
            rows += _expand_records() + _negative_records()
        for r in rows:
            r["output"] = redact(r["output"])
            r["input"]["context"] = redact(r["input"]["context"])
            r["input"]["target"] = redact(r["input"]["target"])
            if a.scrub:
                r["output"] = sc(r["output"])
                r["input"]["context"] = sc(r["input"]["context"])
                r["input"]["target"] = sc(r["input"]["target"])
        rows = [r for r in rows if len(r["output"].splitlines()[-1]) >= 30]
        path = os.path.join(a.out, "selfheal.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        stats["selfheal"] = {m: sum(1 for r in rows if r["mode"] == m) for m in ("A", "B", "C")}
        stats["selfheal_sources"] = {s: sum(1 for r in rows if r["source"] == s)
                                     for s in ("trajectory", "template", "matrix")}
        print("selfheal: A=%d B=%d C=%d -> %s" % (stats["selfheal"]["A"], stats["selfheal"]["B"], stats["selfheal"]["C"], path))

    stats["compression"] = round(1 - stats["lines_out"] / max(1, stats["lines_in"]), 3)
    stats["step_keep_rate"] = round(stats["steps_out"] / max(1, stats["steps_in"]), 3)
    json.dump(stats, open(os.path.join(a.out, "stats.json"), "w"), indent=1)
    if a.json:
        print(json.dumps(stats, indent=1))
    else:
        print("sessions={sessions} steps {steps_in}->{steps_out} (keep {step_keep_rate})".format(**stats))
        print("output lines {lines_in}->{lines_out} (compressed {compression})".format(**stats))
        print("caps={caps} think_calls={think_calls} -> {out}".format(out=a.out, **stats))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
