#!/usr/bin/env python3
"""Hive-SWARM Phase 0: structured DANCE signals + pheromone state.

The swarm talks through files, not tmux panes:
  - worker result text / result-*.md may contain `DANCE <KIND> ...` lines
  - box-local history: <teams>/<code>/dance.jsonl + pheromone.json + tried.md
  - current-run commons: <ecosystem>/dancefloor.jsonl (sanitized)
  - requests (NEED_RECON/NEED_VERIFY) are scanned from result files by team_pool

Only exact, line-anchored DANCE lines are trusted; thinking text and quoted docs
are never parsed. Cross-box records are sanitized (no flags/IPs).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(os.environ.get("PI_CODING_AGENT_DIR") or Path(__file__).resolve().parent.parent)
TEAMS = Path(os.environ.get("TEAM_ROOT") or (ROOT / "teams"))
HIVE = Path(os.environ.get("PI_HIVE_DIR") or (TEAMS.parent / "ecosystem"))

METHOD_CLASSES = (
    "input_injection",
    "weak_secret",
    "credential_brute",
    "template_cve",
    "ssrf_lfi",
    "network_enum",
    "binary_vm",
    "source_disclosure",
)
METHOD_ALIASES = {
    "sqli": "input_injection",
    "sql_injection": "input_injection",
    "login_bypass": "input_injection",
    "weak_key": "weak_secret",
    "secret_key": "weak_secret",
    "brute": "credential_brute",
    "credential_sweep": "credential_brute",
    "nuclei": "template_cve",
    "cve": "template_cve",
    "path_offset": "network_enum",
    "recon": "network_enum",
    "binary": "binary_vm",
    "reverse": "binary_vm",
    "lfi": "ssrf_lfi",
    "ssrf": "ssrf_lfi",
    "source": "source_disclosure",
}
DANCE_RE = re.compile(
    r"^\s*DANCE\s+(FIND|NEED_RECON|NEED_VERIFY|DEAD_END|INTEL|HANDOFF)\b(?:\s+(.*?))?\s*$",
    re.IGNORECASE | re.MULTILINE,
)
FLAG_RE = re.compile(r"flag\{[^}\s]*\}", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _now() -> float:
    return time.time()


def _valid_code(code: str) -> str:
    code = str(code or "").strip().replace("\\", "/").split("/")[-1]
    if not code or code in (".", ".."):
        raise ValueError("invalid box code")
    return code


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)


def _method_from(rest: str) -> str:
    first = (rest.strip().split(None, 1)[0] if rest.strip() else "").lower()
    if first in METHOD_CLASSES:
        return first
    if first in METHOD_ALIASES:
        return METHOD_ALIASES[first]
    low = rest.lower()
    for cls in METHOD_CLASSES:
        if cls in low:
            return cls
    for alias, cls in METHOD_ALIASES.items():
        if re.search(r"(?<![a-z0-9_])" + re.escape(alias) + r"(?![a-z0-9_])", low):
            return cls
    return ""


def sanitize(text: str, limit: int = 500) -> str:
    """Cross-box/commons sanitization: never carry flags or target IPs."""
    s = FLAG_RE.sub("flag{REDACTED}", str(text or ""))
    s = IP_RE.sub("<ip>", s)
    s = " ".join(s.split())
    return s[:limit]


def extract_dances(text: str) -> list[dict]:
    """Parse only explicit final-result lines starting with DANCE."""
    out: list[dict] = []
    for m in DANCE_RE.finditer(str(text or "")):
        kind = m.group(1).upper()
        rest = (m.group(2) or "").strip()
        method = _method_from(rest)
        detail = rest
        if method and rest.split(None, 1):
            first = rest.split(None, 1)[0].lower()
            if first == method or METHOD_ALIASES.get(first) == method:
                detail = rest[len(first):].strip()
        raw = m.group(0).strip()
        out.append({"kind": kind, "method": method, "text": detail[:500], "raw": raw[:500]})
    return out


def box_dir(code: str) -> Path:
    return TEAMS / _valid_code(code)


def pheromone_path(code: str) -> Path:
    return box_dir(code) / "pheromone.json"


def load_pheromone(code: str) -> dict:
    data = _read_json(pheromone_path(code), None)
    if isinstance(data, dict):
        data.setdefault("methods", {})
        data["code"] = _valid_code(code)
        return data
    return {"code": _valid_code(code), "updated": 0, "methods": {}}


def blocked_methods(code: str) -> list[str]:
    d = load_pheromone(code)
    methods = d.get("methods") if isinstance(d.get("methods"), dict) else {}
    return sorted(k for k, v in methods.items() if isinstance(v, dict) and v.get("blocked"))


def record_dances(code: str, agent: str = "", job_id: str = "", text: str = "", *, write_tried: bool = True) -> list[dict]:
    """Record DANCE lines for one finished worker. Idempotent at caller boundary."""
    code = _valid_code(code)
    dances = extract_dances(text)
    if not dances:
        return []
    tdir = box_dir(code)
    tdir.mkdir(parents=True, exist_ok=True)
    now = _now()
    pher = load_pheromone(code)
    methods = pher.setdefault("methods", {})
    box_records: list[dict] = []
    commons: list[dict] = []
    tried_lines: list[str] = []
    for d in dances:
        rec = {
            "ts": now,
            "code": code,
            "job": job_id,
            "agent": agent,
            "kind": d["kind"],
            "method": d["method"],
            "text": d["text"],
            "raw": d["raw"],
        }
        box_records.append(rec)
        c = dict(rec)
        c["text"] = sanitize(c["text"])
        c["raw"] = sanitize(c["raw"])
        c.pop("code", None)  # commons is not keyed to a box path
        commons.append(c)
        if d["method"] and d["kind"] in ("FIND", "DEAD_END"):
            entry = methods.setdefault(
                d["method"],
                {"score": 0.0, "fails": 0, "finds": 0, "blocked": False, "last_at": 0},
            )
            if d["kind"] == "FIND":
                entry["score"] = float(entry.get("score", 0.0)) + 1.0
                entry["finds"] = int(entry.get("finds", 0)) + 1
                entry["blocked"] = False
            else:  # DEAD_END: negative pheromone; two failures block the class
                entry["score"] = float(entry.get("score", 0.0)) - 2.0
                entry["fails"] = int(entry.get("fails", 0)) + 1
                if int(entry["fails"]) >= 2:
                    entry["blocked"] = True
            entry["last_at"] = now
            entry["last_job"] = job_id
            entry["last_text"] = sanitize(d["text"], 200)
        if write_tried and d["kind"] in ("FIND", "DEAD_END", "NEED_RECON", "NEED_VERIFY", "INTEL"):
            tried_lines.append("- %s %s" % (time.strftime("%H:%M"), sanitize(d["raw"], 400)))
        if d["kind"] == "HANDOFF" and str(d.get("text") or "").strip():
            try:
                with (tdir / "handoff.md").open("a", encoding="utf-8") as hf:
                    hf.write("\n## %s HANDOFF %s\n%s\n" % (
                        time.strftime("%H:%M"), job_id or agent or "", sanitize(d.get("text") or "", 1200)))
            except OSError:
                pass
    try:
        with (tdir / "dance.jsonl").open("a", encoding="utf-8") as fh:
            for r in box_records:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    except OSError:
        pass
    try:
        HIVE.mkdir(parents=True, exist_ok=True)
        with (HIVE / "dancefloor.jsonl").open("a", encoding="utf-8") as fh:
            for r in commons:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    except OSError:
        pass
    if tried_lines:
        try:
            with (tdir / "tried.md").open("a", encoding="utf-8") as fh:
                fh.write("\n" + "\n".join(tried_lines) + "\n")
        except OSError:
            pass
    pher["updated"] = now
    try:
        _write_json(pheromone_path(code), pher)
    except OSError:
        pass
    return box_records


def latest_need_recon(code: str, max_age: float = 1800.0) -> list[dict]:
    """Return recent DANCE NEED_RECON requests recorded for a box."""
    p = box_dir(code) / "dance.jsonl"
    out: list[dict] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[-200:]:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("kind") != "NEED_RECON":
                continue
            if _now() - float(r.get("ts") or 0) > max_age:
                continue
            out.append(r)
    except OSError:
        pass
    return out


def result_texts(code: str, since: float = 0.0) -> list[tuple[str, str, str]]:
    """(path, job_id, text) for box-local worker/result files newer than `since`."""
    tdir = box_dir(code)
    if not tdir.is_dir():
        return []
    out: list[tuple[str, str, str]] = []
    try:
        for p in sorted(tdir.glob("worker-*.md")) + sorted(tdir.glob("result-*.md")):
            if not p.is_file() or p.stat().st_size > 2 << 20:
                continue
            if since and p.stat().st_mtime < since - 5:
                continue
            try:
                txt = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            jid = p.stem.split("-", 1)[1] if "-" in p.stem else p.stem
            out.append((str(p), jid, txt))
    except OSError:
        pass
    return out


def need_recon_in_files(code: str, since: float = 0.0) -> list[dict]:
    """Exact DANCE NEED_RECON lines from box result files (not docs/thinking)."""
    out: list[dict] = []
    for path, jid, txt in result_texts(code, since):
        for d in extract_dances(txt):
            if d["kind"] == "NEED_RECON" and d["text"].strip():
                out.append({"path": path, "job": jid, "text": d["text"], "raw": d["raw"]})
    return out


def digest(codes: list[str] | None = None) -> str:
    """Compact status for clock/brief: pending recon + blocked methods."""
    try:
        boxes = sorted(
            p.name for p in TEAMS.iterdir()
            if p.is_dir() and not p.name.startswith(".")
            and (p / "opened_at").exists()
            and not (p / "closed").exists()
            and not (p / "reaped.json").exists()
        )
    except OSError:
        boxes = []
    if codes is not None:
        boxes = [c for c in boxes if c in set(codes)]
    dead: list[str] = []
    recon: list[str] = []
    for code in boxes[:20]:
        try:
            b = blocked_methods(code)
            if b:
                dead.append(f"{code}:{','.join(b[:2])}")
            if latest_need_recon(code):
                recon.append(code)
        except Exception:
            continue
    parts: list[str] = []
    if recon:
        parts.append("RECON " + ",".join(recon))
    if dead:
        parts.append("DEAD " + ",".join(dead[:4]))
    return " | ".join(parts)


def cmd_ingest(args) -> int:
    text = args.text or ""
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    recs = record_dances(args.code, args.agent, args.job, text)
    print(json.dumps({"code": args.code, "dances": len(recs), "kinds": [r["kind"] for r in recs]}, ensure_ascii=False))
    return 0


def cmd_show(args) -> int:
    print(json.dumps(load_pheromone(args.code), ensure_ascii=False, indent=1))
    return 0


def cmd_brief(args) -> int:
    print(digest())
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Hive-SWARM structured DANCE/pheromone hive")
    sub = ap.add_subparsers(dest="cmd")
    ing = sub.add_parser("ingest", help="ingest DANCE lines from a result file/text")
    ing.add_argument("--code", required=True)
    ing.add_argument("--agent", default="")
    ing.add_argument("--job", default="")
    ing.add_argument("--file", default="")
    ing.add_argument("--text", default="")
    ing.set_defaults(fn=cmd_ingest)
    sh = sub.add_parser("show", help="show a box pheromone JSON")
    sh.add_argument("--code", required=True)
    sh.set_defaults(fn=cmd_show)
    br = sub.add_parser("brief", help="print hive digest")
    br.set_defaults(fn=cmd_brief)
    args = ap.parse_args(argv)
    if not getattr(args, "fn", None):
        ap.print_help()
        return 2
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
