#!/usr/bin/env python3
"""fingerprint.py - structural family fingerprint + playbook similarity.

A fingerprint is a small set of structural dimensions, not a text embedding:

  category      web / pwn / rev / crypto / forensics / misc / ...
  surface       http / tcp / file / binary / pcap / disk / memory
  tech          flask / nginx / php / java / jwt / ...
  primitives    ssti / sqli / uaf / tcache / rsa-small-e / ...
  oracle        response_diff / timing / flag_file / crypto_math / ...
  entrypoints   ports and paths
  family        normalized e.g. web.ssti.flask

Similarity is weighted set overlap. It is deliberately explainable so an agent
can see why a past box is considered "the same family".

Examples:
  python fingerprint.py build --text "Flask app, name parameter, {{7*7}}"
  python fingerprint.py similar --board teams/g-01/.pi-board/board.json
  python fingerprint.py similar --text "nginx PHP upload bypass"
  python fingerprint.py selftest
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import re
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

VERSION = 1

CATEGORY_TERMS = {
    "web": ["http", "https", "web", "url", "cookie", "jwt", "xss", "sqli", "ssti", "ssrf", "xxe", "upload", "flask", "django", "php", "nginx", "apache", "graphql", "oauth"],
    "pwn": ["pwn", "overflow", "heap", "stack", "rop", "uaf", "tcache", "seccomp", "shellcode", "format string", "libc", "canary", "got", "ret2"],
    "rev": ["reverse", "ghidra", "ida", "radare", "opcode", "bytecode", "wasm", "apk", "dex", "anti-debug", "vm", "disasm"],
    "crypto": ["rsa", "aes", "ecc", "ecdsa", "lattice", "prng", "nonce", "cipher", "crypto", "modulus", "coppersmith", "padding", "diffie", "hash"],
    "forensics": ["pcap", "memory", "disk", "forensic", "stego", "wireshark", "volatility", "image", "audio", "usb", "registry", "timeline"],
    "osint": ["osint", "geolocation", "whois", "domain", "dns", "social", "image search", "street view"],
    "ai": ["llm", "prompt injection", "adversarial", "model", "jailbreak", "embedding"],
    "cloud": ["aws", "azure", "gcp", "kubernetes", "k8s", "container", "docker", "iam", "s3"],
    "ad": ["active directory", "kerberos", "bloodhound", "ldap", "ntlm", "adcs", "domain controller"],
    "mobile": ["android", "ios", "apk", "frida", "mobile"],
    "misc": ["pyjail", "bash jail", "encoding", "qr", "game", "vm", "misc"],
}

TECH_TERMS = [
    "nginx", "apache", "flask", "django", "fastapi", "php", "laravel", "java", "spring",
    "node", "express", "python", "ruby", "rails", "go", "rust", "mysql", "postgres",
    "sqlite", "redis", "mongodb", "jwt", "oauth", "graphql", "docker", "k8s",
    "kubernetes", "linux", "windows", "android", "wasm", "apk", "pcap", "golang",
]

PRIMITIVE_TERMS = [
    "sqli", "sql injection", "ssti", "template injection", "jinja", "twig", "freemarker", "{{", "ssrf", "xxe", "lfi", "rfi", "rce", "upload",
    "deserialization", "jwt", "auth bypass", "idor", "race condition", "request smuggling",
    "prototype pollution", "xss", "open redirect", "path traversal", "command injection",
    "buffer overflow", "stack overflow", "heap overflow", "uaf", "use-after-free",
    "double free", "tcache", "fastbin", "unsorted bin", "rop", "srop", "ret2libc",
    "format string", "seccomp", "shellcode", "kernel", "modprobe", "dirty pipe",
    "rsa small e", "small_e", "common modulus", "wiener", "coppersmith", "hastad",
    "padding oracle", "ecb", "cbc", "gcm nonce reuse", "nonce reuse", "prng",
    "mt19937", "lattice", "lll", "ecdsa nonce", "invalid curve", "pyjail", "bash jail",
    "custom vm", "bytecode", "anti-debug", "packer", "upx", "stego", "lsb", "qr",
    "pcap", "memory dump", "disk image", "usb hid", "sstv", "morse",
]

ORACLE_TERMS = {
    "response_diff": ["response diff", "different response", "length difference", "status difference", "boolean", "true/false", "reflected"],
    "timing": ["timing", "sleep", "delay", "time-based", "blind"],
    "error": ["error", "traceback", "exception", "stack trace", "500"],
    "callback": ["callback", "oob", "dnslog", "collaborator", "external interaction"],
    "flag_file": ["flag file", "/flag", "cat /flag", "flag.txt", "read flag"],
    "crypto_math": ["modulus", "plaintext", "ciphertext", "factor", "discrete log", "lattice"],
    "file_read": ["file read", "lfi", "path traversal", "/etc/passwd"],
}

SURFACE_TERMS = {
    "http": ["http", "https", "url", "web", "cookie", "header", "request"],
    "tcp": ["tcp", "port", "socket", "nc ", "netcat"],
    "file": ["file", "attachment", "zip", "image", "pcap", "disk", "memory dump"],
    "binary": ["binary", "elf", "pe", "exe", "so", "apk"],
    "pcap": ["pcap", "wireshark", "tshark", "traffic"],
    "disk": ["disk", "image", "foremost", "sleuthkit", "partition"],
    "memory": ["memory dump", "volatility", "lsass", "ram"],
}

PRIMITIVE_ALIASES = {
    "template injection": "ssti",
    "jinja": "ssti",
    "twig": "ssti",
    "freemarker": "ssti",
    "{{": "ssti",
    "sql injection": "sqli",
    "use-after-free": "uaf",
    "small_e": "rsa small e",
    "rsa small e": "rsa small e",
    "path traversal": "lfi",
    "file read": "lfi",
    "command injection": "rce",
    "custom vm": "custom vm",
}

STOP = {"the", "and", "for", "with", "this", "that", "from", "are", "was", "were", "http", "https"}


def now_norm(text: str) -> str:
    return " ".join(str(text or "").lower().split())


def contains(text: str, term: str) -> bool:
    if " " in term:
        return term in text
    return re.search(rf"(?<![a-z0-9_]){re.escape(term)}(?![a-z0-9_])", text) is not None


def detect(text: str, mapping: dict[str, list[str]]) -> list[str]:
    found = []
    for key, terms in mapping.items():
        if any(contains(text, term) for term in terms):
            found.append(key)
    return sorted(set(found))


def detect_flat(text: str, terms: list[str]) -> list[str]:
    return sorted({term for term in terms if contains(text, term)})


def normalize_family(value: str) -> str:
    value = str(value or "").strip().lower()
    value = re.sub(r"[\s/\\|,;:]+", ".", value)
    value = re.sub(r"[^a-z0-9_.+-]", "", value)
    value = re.sub(r"\.+", ".", value).strip(".")
    return value


def build(
    text: str,
    family: str | None = None,
    tech: list[str] | None = None,
    primitives: list[str] | None = None,
    ports: list[str] | None = None,
    oracle: list[str] | None = None,
) -> dict[str, Any]:
    body = now_norm(text)
    categories = detect(body, CATEGORY_TERMS)
    category = categories[0] if categories else "misc"
    techs = sorted(set(detect_flat(body, TECH_TERMS)) | {t.lower() for t in (tech or [])})
    prims = {PRIMITIVE_ALIASES.get(p, p) for p in detect_flat(body, PRIMITIVE_TERMS)}
    prims |= {PRIMITIVE_ALIASES.get(p.lower(), p.lower()) for p in (primitives or [])}
    prims = sorted(prims)
    surfaces = detect(body, SURFACE_TERMS)
    oracles = sorted(set(detect(body, ORACLE_TERMS)) | {o.lower() for o in (oracle or [])})
    port_list = sorted({str(p) for p in (ports or []) if str(p).strip()})
    if not port_list:
        port_list = sorted(set(re.findall(r"(?<!\d):(\d{2,5})(?!\d)", body)))
        port_list += sorted(set(re.findall(r"(?:^|\s)(?:port|http)\s+(\d{2,5})(?=\s|$)", body)))
        port_list = sorted(set(port_list))
    family_norm = normalize_family(family or "")
    if not family_norm:
        family_norm = ".".join([category] + ([prims[0]] if prims else []) + ([techs[0]] if techs else []))
    core = {
        "category": category,
        "family": family_norm,
        "surface": surfaces,
        "tech": techs,
        "primitives": prims,
        "oracle": oracles,
        "entrypoints": port_list,
    }
    raw = json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    core["hash"] = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]
    core["version"] = VERSION
    return core


def set_similarity(left: list[str] | set[str], right: list[str] | set[str]) -> float:
    a, b = set(left or []), set(right or [])
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def similarity(a: dict[str, Any], b: dict[str, Any]) -> tuple[float, dict[str, float]]:
    parts: dict[str, float] = {}
    parts["category"] = 0.25 if a.get("category") == b.get("category") else 0.0
    fa, fb = str(a.get("family") or ""), str(b.get("family") or "")
    if fa and fb and fa == fb:
        parts["family"] = 0.35
    elif fa and fb and fa.split(".")[0] == fb.split(".")[0]:
        parts["family"] = 0.10
    else:
        parts["family"] = 0.0
    parts["primitives"] = 0.20 * set_similarity(a.get("primitives", []), b.get("primitives", []))
    parts["tech"] = 0.10 * set_similarity(a.get("tech", []), b.get("tech", []))
    parts["surface"] = 0.05 * set_similarity(a.get("surface", []), b.get("surface", []))
    parts["oracle"] = 0.03 * set_similarity(a.get("oracle", []), b.get("oracle", []))
    parts["entrypoints"] = 0.02 * set_similarity(a.get("entrypoints", []), b.get("entrypoints", []))
    score = min(1.0, sum(parts.values()))
    return round(score, 4), {k: round(v, 4) for k, v in parts.items()}


def board_text(data: dict[str, Any]) -> str:
    parts: list[str] = [str(data.get("goal") or ""), str(data.get("family") or ""), str(data.get("playbook") or "")]
    for item in data.get("memory", []) if isinstance(data.get("memory"), list) else []:
        if isinstance(item, dict):
            parts.extend(str(item.get(k) or "") for k in ("title", "summary", "evidence"))
    for item in data.get("ideas", []) if isinstance(data.get("ideas"), list) else []:
        if isinstance(item, dict):
            parts.extend(str(item.get(k) or "") for k in ("content", "result"))
    return "\n".join(parts)


def board_record(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    computed = build(board_text(data), family=data.get("family") or None)
    fp = data.get("fingerprint")
    if not isinstance(fp, dict) or fp.get("hash") != computed.get("hash"):
        fp = computed
    return {
        "kind": "board",
        "id": path.parent.parent.name if path.parent.name == ".pi-board" else path.parent.name,
        "source": str(path),
        "family": str(data.get("family") or fp.get("family") or ""),
        "playbook": str(data.get("playbook") or ""),
        "fingerprint": fp,
        "text": board_text(data),
    }


def finding_records(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3)
        conn.row_factory = sqlite3.Row
        cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
        wanted = [c for c in ("id", "title", "status", "severity", "evidence", "request", "response", "notes", "updated_at", "family", "playbook", "fingerprint") if c in cols]
        rows = conn.execute(f"SELECT {', '.join(wanted)} FROM findings").fetchall()
        conn.close()
    except Exception:
        return records
    for row in rows:
        text = "\n".join(str(row[k] or "") for k in ("title", "evidence", "request", "response", "notes") if k in row.keys())
        fp = None
        if "fingerprint" in row.keys() and row["fingerprint"]:
            with contextlib.suppress(Exception):
                fp = json.loads(row["fingerprint"])
        family = str(row["family"] or "") if "family" in row.keys() else ""
        if not isinstance(fp, dict) or not fp.get("hash"):
            fp = build(text, family=family or None)
        records.append(
            {
                "kind": "finding",
                "id": f"F{int(row['id']):03d}",
                "source": str(path),
                "family": family or str(fp.get("family") or ""),
                "playbook": str(row["playbook"] or "") if "playbook" in row.keys() else "",
                "fingerprint": fp,
                "text": text,
            }
        )
    return records


def iter_records(root: Path, box: str | None = None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    teams = root / "teams"
    if teams.exists():
        for tdir in sorted(p for p in teams.iterdir() if p.is_dir()):
            if box and tdir.name != box:
                continue
            for board in (tdir / ".pi-board" / "board.json", tdir / "board.json"):
                if board.exists():
                    rec = board_record(board)
                    if rec:
                        records.append(rec)
            for db in (tdir / "findings.db",):
                if db.exists():
                    records.extend(finding_records(db))
    for board in (Path.cwd() / ".pi-board" / "board.json", Path.cwd() / "board.json"):
        if board.exists():
            rec = board_record(board)
            if rec:
                records.append(rec)
    for db in (Path.cwd() / ".pi-findings" / "findings.db", Path.cwd() / "findings.db"):
        if db.exists():
            records.extend(finding_records(db))
    return records


def query_from_text(text: str, family: str | None = None) -> dict[str, Any]:
    return build(text, family=family)


def format_match(record: dict[str, Any], score: float, parts: dict[str, float]) -> str:
    why = ", ".join(f"{k}:{v}" for k, v in parts.items() if v)
    return (
        f"- **{score:.3f}** `{record.get('family') or '-'}` "
        f"[{record.get('kind')}] {record.get('id')} — {record.get('source')}\n"
        f"  why: {why or '-'}\n"
        f"  playbook: {clip(record.get('playbook') or '-', 240)}"
    )


def clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def cmd_build(args: argparse.Namespace) -> int:
    text = args.text or ""
    if args.file:
        text += "\n" + Path(args.file).expanduser().read_text(encoding="utf-8", errors="replace")
    fp = build(text, family=args.family, tech=args.tech, primitives=args.primitive, ports=args.port, oracle=args.oracle)
    print(json.dumps(fp, ensure_ascii=False, indent=2))
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    left = json.loads(Path(args.a).expanduser().read_text(encoding="utf-8"))
    right = json.loads(Path(args.b).expanduser().read_text(encoding="utf-8"))
    score, parts = similarity(left, right)
    print(json.dumps({"score": score, "parts": parts, "a": left.get("family"), "b": right.get("family")}, ensure_ascii=False, indent=2))
    return 0


def cmd_similar(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser().resolve()
    if args.board:
        rec = board_record(Path(args.board).expanduser().resolve())
        if not rec:
            print("fingerprint: cannot read board", file=sys.stderr)
            return 2
        query = rec["fingerprint"]
    else:
        text = args.text or ""
        if args.file:
            text += "\n" + Path(args.file).expanduser().read_text(encoding="utf-8", errors="replace")
        query = build(text, family=args.family)
    records = [rec for rec in iter_records(root, box=args.box) if rec["source"]]
    scored = []
    for rec in records:
        score, parts = similarity(query, rec["fingerprint"])
        if score > 0:
            scored.append((score, parts, rec))
    scored.sort(key=lambda item: -item[0])
    if args.json:
        print(json.dumps(
            {
                "query": query,
                "matches": [
                    {"score": score, "parts": parts, "kind": rec["kind"], "id": rec["id"], "source": rec["source"], "family": rec.get("family"), "playbook": rec.get("playbook")}
                    for score, parts, rec in scored[: max(1, args.limit)]
                ],
            },
            ensure_ascii=False,
            indent=2,
        ))
        return 0
    print(f"# Structural matches for `{query['family']}`\n")
    print("Query:", json.dumps({k: query[k] for k in ("category", "surface", "tech", "primitives", "oracle", "entrypoints")}, ensure_ascii=False))
    print()
    if not scored:
        print("No structural matches.")
        return 0
    for score, parts, rec in scored[: max(1, args.limit)]:
        print(format_match(rec, score, parts))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    a = build("Flask SSTI app name parameter reflected {{7*7}} HTTP port 80", family="web.ssti.flask")
    b = build("Django template injection via name parameter, URL path /?name=, http 8080", family="web.ssti.django")
    c = build("heap note manager UAF tcache libc binary ELF", family="pwn.heap.tcache")
    assert a["category"] == "web"
    assert "ssti" in a["primitives"]
    assert "http" in a["surface"]
    score_ab, _ = similarity(a, b)
    score_ac, _ = similarity(a, c)
    assert score_ab > score_ac, (score_ab, score_ac)
    assert score_ab > 0.4
    assert a["hash"] == build("Flask SSTI app name parameter reflected {{7*7}} HTTP port 80", family="web.ssti.flask")["hash"]
    print("PASS: fingerprint selftest")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Structural family fingerprint + playbook similarity")
    sub = p.add_subparsers(dest="command", required=True)

    build_p = sub.add_parser("build")
    build_p.add_argument("--text", default="")
    build_p.add_argument("--file")
    build_p.add_argument("--family")
    build_p.add_argument("--tech", action="append", default=[])
    build_p.add_argument("--primitive", action="append", default=[])
    build_p.add_argument("--port", action="append", default=[])
    build_p.add_argument("--oracle", action="append", default=[])

    cmp_p = sub.add_parser("compare")
    cmp_p.add_argument("--a", required=True)
    cmp_p.add_argument("--b", required=True)

    sim = sub.add_parser("similar")
    sim.add_argument("--root", default=str(Path.home() / ".pi" / "agent"))
    sim.add_argument("--board")
    sim.add_argument("--text")
    sim.add_argument("--file")
    sim.add_argument("--family")
    sim.add_argument("--box")
    sim.add_argument("--limit", type=int, default=8)
    sim.add_argument("--json", action="store_true")

    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    if args.command == "selftest":
        return cmd_selftest(args)
    if args.command == "build":
        return cmd_build(args)
    if args.command == "compare":
        return cmd_compare(args)
    if args.command == "similar":
        return cmd_similar(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
