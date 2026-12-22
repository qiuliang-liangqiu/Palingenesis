#!/usr/bin/env python3
"""rgkit.triage - platform-agnostic first-pass fingerprint (the 30-minute pass).

Absorbs: bin/triage.sh, run25a/work/scan*.py, the manual "curl + grep title +
guess 5 paths" loop, and the A/B/C/D classification used in every run.

Usage
    python bin/rgkit.py triage --addr <target:port>
    python bin/rgkit.py triage --addr <target:port> --wait 15   # retry while booting

Output: prints a card and writes <workdir>/triage/<id>.json + .md
Category rules (deterministic, so triage does not depend on mood):
    A  a 5-minute entry is visible   (unauth admin/upload/debug, leaked creds, error trace)
    B  known product+version         (framework/CVE-bearing tech string found)
    C  needs a chain or heavy RE      (login wall, custom protocol, no version)
    D  no reachable surface           (all probes failed => re-probe, do not judge)
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

# tech -> (category hint, why) ------------------------------------------------
def _load_tech():
    """技术栈 -> (category, why). 数据文件，不在代码里写死某一轮题目集的经验。

    优先级: $RGKIT_TECH > <pkg>/data/tech.json > {}（空表时只靠通用启发式分类）
    """
    import json as _json
    cand = [os.environ.get("RGKIT_TECH"),
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "tech.json")]
    for p in cand:
        if p and os.path.exists(p):
            try:
                raw = _json.load(open(p, encoding="utf-8"))
            except Exception:
                continue
            return {k: (v.get("cat", "C"), v.get("why", "")) if isinstance(v, dict)
                    else (v[0], v[1]) for k, v in raw.items()}
    return {}


KNOWN = _load_tech()
A_HINTS = [
    (r"test account|测试账号|默认账号|default account", "leaked test credentials on the page"),
    (r"X-API-Key|api_key|apiKey", "API key exposed in JS"),
    (r"stack trace|Traceback|SQLSTATE|Warning:.*on line", "error detail leaks"),
    (r"upload|上传", "upload surface"),
    (r"debug|actuator|console", "debug surface"),
]
BAD_TITLES = (r"500 internal server error", r"404 not found", r"error response",
              r"bad request", r"service unavailable")
PATH_PROBES = ["/", "/robots.txt", "/.git/HEAD", "/src", "/login", "/admin",
               "/api", "/upload", "/download", "/debug", "/health", "/status",
               "/index.php", "/login.php"]
FLAG_RE = re.compile(r"(?i)\b(?:flag|htb|gctc|gctf|ctf|dc|ictf|picoctf)\{[^}]{1,200}\}")


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def tcp(host, port, timeout=3.0):
    try:
        s = socket.create_connection((host, port), timeout)
        banner = b""
        try:
            s.settimeout(1.5)
            banner = s.recv(400)
        except Exception:
            pass
        s.close()
        return {"port": port, "open": True, "banner": banner[:200].decode("latin-1", "replace")}
    except Exception as e:  # noqa: BLE001
        return {"port": port, "open": False, "err": type(e).__name__}


def http(url, timeout=6.0, method="GET"):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "rgkit/triage"},
                                     method=method)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(200000)
            return {"url": url, "status": r.status, "len": len(body),
                    "headers": dict(r.headers),
                    "body": body.decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(50000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"url": url, "status": e.code, "len": len(body),
                "headers": dict(e.headers or {}), "body": body}
    except Exception as e:  # noqa: BLE001
        return {"url": url, "status": None, "err": type(e).__name__, "body": ""}


def fingerprint(addr, ports=None, wait=0):
    host, _, port = addr.rpartition(":")
    port = int(port or 80)
    ports = sorted(set((ports or []) + [port]))
    t0 = time.time()
    while True:
        res = [tcp(host, p) for p in ports]
        if any(r["open"] for r in res) or time.time() - t0 >= wait:
            break
        time.sleep(5)
    opened = [r["port"] for r in res if r["open"]]
    card = {"id": addr.replace(":", "_"), "addr": addr, "host": host, "at": _now(),
            "waited_s": round(time.time() - t0, 1), "ports": res, "open_ports": opened,
            "http": [], "paths": [], "tech": [], "title": "", "category": "D",
            "reasons": [], "flags": []}
    if not opened:
        card["reasons"].append("no TCP port answered within %.0fs" % (time.time() - t0))
        return card
    schemes = []
    for p in opened:
        for scheme in ("http", "https"):
            schemes.append("%s://%s:%d/" % (scheme, host, p))
    best = None
    for u in schemes:
        r = http(u)
        if r.get("status"):
            card["http"].append({"url": u, "status": r["status"], "len": r["len"],
                                 "server": r.get("headers", {}).get("Server", "")})
            if best is None or (r["len"] > best["len"]):
                best = r
    if best:
        body = best.get("body", "")
        card["title"] = (re.search(r"<title>([^<]*)", body, re.I) or [None, ""])[1].strip()
        low = (body + json.dumps(best.get("headers", {}))).lower()
        for k, (cat, why) in KNOWN.items():
            if k in low:
                card["tech"].append({"name": k, "why": why})
        for pat, why in A_HINTS:
            if re.search(pat, body, re.I):
                card["reasons"].append(why)
        for p in PATH_PROBES:
            r = http(best["url"].rstrip("/") + p)
            card["paths"].append({"path": p, "status": r.get("status"),
                                  "len": r.get("len", 0)})
    card["flags"] = sorted(set(FLAG_RE.findall(best.get("body", "") if best else "")))
    card["category"], card["reasons"] = classify(card)
    return card


def classify(card):
    reasons = list(card.get("reasons") or [])
    tech_cat = "D"
    for t in card.get("tech") or []:
        c, why = KNOWN.get(t["name"], ("C", ""))
        reasons.append("%s: %s" % (t["name"], why))
        if c == "B":
            tech_cat = "B"
    if card.get("flags"):
        return "A", reasons + ["flag-like string already in the response"]
    if any(r in ("leaked test credentials on the page", "API key exposed in JS",
                 "error detail leaks", "debug surface") for r in reasons):
        return "A", reasons
    if tech_cat == "B":
        return "B", reasons
    body_titles = (card.get("title") or "").lower()
    if any(re.search(b, body_titles) for b in BAD_TITLES):
        return "D", reasons + ["only error pages answered"]
    if card.get("paths"):
        ok = [p for p in card["paths"] if p.get("status") and p["status"] < 400]
        if len(ok) <= 2:
            return "C", reasons + ["few distinct 2xx/3xx paths: custom app"]
        return "C", reasons + ["custom app, %d live paths" % len(ok)]
    return "C", reasons




def card_md(card):
    lines = ["## %s  →  %s" % (card["id"], card["category"]),
             "- at: %s   waited: %ss   open: %s" % (card["at"], card["waited_s"],
                                                    card["open_ports"] or "NONE"),
             "- title: %s" % (card["title"] or "-"),
             "- tech: %s" % (", ".join(t["name"] for t in card["tech"]) or "-"),
             "- why %s: %s" % (card["category"], "; ".join(card["reasons"][:6]) or "-")]
    if card.get("flags"):
        lines.append("- FLAG IN RESPONSE: %s" % ", ".join(card["flags"]))
    live = [p for p in card.get("paths") or [] if p.get("status") and p["status"] < 400]
    if live:
        lines.append("- live paths: %s" % ", ".join("%s=%s" % (p["path"], p["status"])
                                                    for p in live[:10]))
    return "\n".join(lines)


def hint(card):
    cat = card["category"]
    if cat == "A":
        return "open it now and take the 5-minute entry; do not triage further"
    if cat == "B":
        tech = (card["tech"] or [{}])[0].get("name", "?")
        return ("known product (%s): check the version, then the public CVE path; "
                "escalate before any brute force" % tech)
    if cat == "C":
        return ("custom app: pull the full HTML/JS, list parameters, then pick one "
                "class (LFI / SSTI / upload / SQLi / SSRF); 15-min rule applies")
    return ("no surface yet: re-probe after >=90s (R7/R8) before any judgement; "
            "if still nothing, park it as scheduling, not as broken (R3)")


def run(addr, workdir=".", ports=None, wait=0, quiet=False):
    card = fingerprint(addr, ports=ports, wait=wait)
    d = os.path.join(workdir, "triage")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, card["id"] + ".json"), "w", encoding="utf-8") as f:
        json.dump(card, f, ensure_ascii=False, indent=1)
    md = card_md(card) + "\n- NEXT: " + hint(card) + "\n"
    with open(os.path.join(d, "triage.md"), "a", encoding="utf-8") as f:
        f.write(md + "\n")
    if not quiet:
        print(md)
    return card


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        print(__doc__)
        sys.exit(0)
    run(a[0], workdir=os.environ.get("RGKIT_WORKDIR", "."))
