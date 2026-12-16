#!/usr/bin/env python3
"""recall.py - keyword + TF-IDF experience recall over boards, traces, findings.

Zero external dependencies. It indexes:
  - boards: teams/*/.pi-board/board.json, ./.pi-board/board.json
  - traces: teams/*/trace.jsonl (aggregated per session)
  - findings: teams/*/findings.db, ./.pi-findings/findings.db
  - notes: teams/*/*.md, teams/*/triage.txt, teams/*/.pi-plan/current.md

The "vector" is a local TF-IDF bag-of-words vector (Latin words + Chinese
bigrams), not an embedding model. That keeps it fast and offline; it is a
recall aid, not a semantic oracle.

Examples:
  python recall.py --query "SSTI Flask name"
  python recall.py --query "JWT key confusion" --kind finding
  python recall.py --query "nmap 80" --box g-01 --limit 5
  python recall.py selftest
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import re
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

LATIN_RE = re.compile(r"[a-z0-9_]{2,}")
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
STOP = {
    "the", "and", "for", "with", "this", "that", "from", "are", "was", "were",
    "has", "have", "had", "not", "but", "you", "your", "our", "its", "can",
    "will", "shall", "http", "https", "www", "com", "true", "false", "null",
    "the", "a", "an", "of", "to", "in", "on", "is", "it", "as", "at", "by",
}
KIND_BOOST = {"finding": 0.08, "board": 0.05, "plan": 0.03, "note": 0.02, "trace": 0.0}
CLEANROOM = (os.environ.get("EVAL_CLEANROOM") or os.environ.get("PI_CLEANROOM") or "0").lower() in ("1", "true", "yes", "on")


def clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def tokens(text: str) -> list[str]:
    lower = str(text or "").lower()
    out = [word for word in LATIN_RE.findall(lower) if word not in STOP and len(word) > 1]
    chars = CJK_RE.findall(lower)
    out.extend(chars)
    out.extend(chars[i] + chars[i + 1] for i in range(len(chars) - 1))
    return out


def read_board(path: Path, box: str) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return docs
    goal = str(data.get("goal") or "")
    family = str(data.get("family") or "")
    playbook = str(data.get("playbook") or "")
    head = "\n".join(x for x in (goal, f"family {family}" if family else "", playbook) if x)
    if head:
        docs.append({"kind": "board", "id": "goal", "title": f"{box} goal {family}", "text": head, "source": str(path), "ts": str(data.get("updated_at", "")), "family": family})
    for item in data.get("memory", []) if isinstance(data.get("memory"), list) else []:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or item.get("summary") or item.get("content") or "")
        summary = str(item.get("summary") or item.get("content") or "")
        evidence = str(item.get("evidence") or "")
        text = "\n".join(x for x in (title, summary, evidence) if x)
        if text:
            docs.append(
                {
                    "kind": "board",
                    "id": str(item.get("id", "?")),
                    "title": f"{box} {item.get('kind', 'memory')} {title or item.get('id', '')}",
                    "text": text,
                    "source": str(path),
                    "ts": str(item.get("updated_at", "")),
                    "family": family,
                }
            )
    for item in data.get("ideas", []) if isinstance(data.get("ideas"), list) else []:
        if not isinstance(item, dict):
            continue
        text = "\n".join(str(x) for x in (item.get("content"), item.get("result")) if x)
        if text:
            docs.append(
                {
                    "kind": "board",
                    "id": str(item.get("id", "?")),
                    "title": f"{box} idea {item.get('status', '?')} {item.get('content', '')}",
                    "text": text,
                    "source": str(path),
                    "ts": str(item.get("updated_at", "")),
                }
            )
    return docs


def read_trace(path: Path, box: str) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                groups[str(event.get("session") or "unknown")].append(event)
    except OSError:
        return []
    docs: list[dict[str, Any]] = []
    for session, events in groups.items():
        parts: list[str] = []
        timestamps: list[str] = []
        for event in events[:2000]:
            kind = event.get("event")
            if event.get("ts"):
                timestamps.append(str(event["ts"]))
            if kind == "tool_call":
                parts.append(f"{event.get('tool')} {event.get('args_preview')}")
            elif kind == "tool_result":
                parts.append(f"{event.get('tool')} result {event.get('preview')}")
            elif kind == "turn_end":
                parts.append(str(event.get("assistant_preview") or ""))
            elif kind == "flag_candidate":
                parts.append(f"flag {event.get('value')}")
            elif kind == "session_start":
                parts.append(f"model {event.get('model')} cwd {event.get('cwd')}")
        text = "\n".join(part for part in parts if part.strip())
        if text:
            docs.append(
                {
                    "kind": "trace",
                    "id": session[:8],
                    "title": f"{box} trace {session[:8]}",
                    "text": text[:20000],
                    "source": str(path),
                    "ts": timestamps[-1] if timestamps else "",
                }
            )
    return docs


def read_findings(path: Path, box: str) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=3)
        conn.row_factory = sqlite3.Row
        cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
        wanted = [c for c in ("id", "title", "status", "severity", "evidence", "request", "response", "notes", "updated_at", "family", "playbook") if c in cols]
        rows = conn.execute(f"SELECT {', '.join(wanted)} FROM findings").fetchall()
        conn.close()
    except Exception:
        return docs
    for row in rows:
        values = [row["title"], row["status"], row["severity"], row["evidence"], row["request"], row["response"], row["notes"]]
        if "family" in row.keys():
            values.append(row["family"])
        if "playbook" in row.keys():
            values.append(row["playbook"])
        text = "\n".join(str(x) for x in values if x)
        docs.append(
            {
                "kind": "finding",
                "id": f"F{int(row['id']):03d}",
                "title": f"{box} finding {row['status']} {row['title']}",
                "text": text,
                "source": str(path),
                "ts": str(row["updated_at"]),
                "family": str(row["family"] or "") if "family" in row.keys() else "",
                "playbook": str(row["playbook"] or "") if "playbook" in row.keys() else "",
            }
        )
    return docs


def read_notes(path: Path, box: str) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    if not text.strip():
        return []
    return [
        {
            "kind": "note",
            "id": path.name,
            "title": f"{box} {path.name}",
            "text": text[:25000],
            "source": str(path),
            "ts": "",
        }
    ]


def collect_docs(root: Path, box: str | None = None) -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    teams = root / "teams"
    cwd = Path.cwd()
    # current workspace state
    for board in (cwd / ".pi-board" / "board.json", cwd / "board.json"):
        if board.exists():
            docs.extend(read_board(board, box or "cwd"))
    for db in (cwd / ".pi-findings" / "findings.db", cwd / "findings.db"):
        if db.exists():
            docs.extend(read_findings(db, box or "cwd"))
    for plan in (cwd / ".pi-plan" / "current.md",):
        if plan.exists():
            docs.extend(read_notes(plan, box or "cwd"))
    # team boxes: cleanroom only allows the current box
    team_dirs: list[Path] = []
    if teams.exists() and not CLEANROOM:
        team_dirs = sorted(p for p in teams.iterdir() if p.is_dir())
    elif teams.exists() and CLEANROOM:
        current = (os.environ.get("TEAM_BOX_DIR") or os.environ.get("PI_BOX_DIR") or "").strip()
        if current:
            cand = Path(current).expanduser()
            if cand.is_dir() and cand.parent == teams:
                team_dirs = [cand]
    if team_dirs:
        for tdir in team_dirs:
            if box and tdir.name != box:
                continue
            b = tdir.name
            for board in (tdir / ".pi-board" / "board.json", tdir / "board.json"):
                if board.exists():
                    docs.extend(read_board(board, b))
            trace = tdir / "trace.jsonl"
            if trace.exists():
                docs.extend(read_trace(trace, b))
            for db in (tdir / "findings.db",):
                if db.exists():
                    docs.extend(read_findings(db, b))
            for note in sorted(tdir.glob("*.md")):
                if note.name.startswith("."):
                    continue
                docs.extend(read_notes(note, b))
            for note in (tdir / "triage.txt", tdir / ".pi-plan" / "current.md"):
                if note.exists():
                    docs.extend(read_notes(note, b))
    # de-duplicate by source + id + title
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for doc in docs:
        key = (doc["source"], doc["id"], doc["title"])
        unique[key] = doc
    return list(unique.values())


def search(docs: list[dict[str, Any]], query: str, limit: int, kind: str | None = None, family: str | None = None) -> list[dict[str, Any]]:
    q_tokens = tokens(query)
    if not q_tokens:
        return []
    filtered = [
        doc
        for doc in docs
        if (not kind or doc["kind"] == kind)
        and (not family or family.lower() in str(doc.get("family", "")).lower())
    ]
    doc_tokens = [Counter(tokens(doc["text"] + "\n" + doc["title"])) for doc in filtered]
    n = len(filtered)
    df: Counter[str] = Counter()
    for counter in doc_tokens:
        for token in set(counter):
            df[token] += 1
    q_set = set(q_tokens)
    results: list[dict[str, Any]] = []
    for doc, counter in zip(filtered, doc_tokens):
        if not counter:
            continue
        score = 0.0
        for token in q_set:
            tf = counter.get(token, 0)
            if not tf:
                continue
            idf = math.log((n + 1) / (df[token] + 1)) + 1.0
            score += (1 + math.log(tf)) * idf
        # normalize by document length, then keyword coverage boost
        score /= math.sqrt(sum((1 + math.log(v)) ** 2 for v in counter.values()))
        hits = sum(1 for token in q_set if counter.get(token))
        score += 0.08 * (hits / max(1, len(q_set)))
        score += KIND_BOOST.get(doc["kind"], 0.0)
        if score <= 0:
            continue
        # snippet around first query token
        text = doc["text"]
        lower = text.lower()
        pos = -1
        for token in q_tokens:
            pos = lower.find(token)
            if pos >= 0:
                break
        if pos >= 0:
            start = max(0, pos - 100)
            snippet = text[start : start + 320]
        else:
            snippet = text[:320]
        results.append({**doc, "score": round(score, 4), "snippet": clip(snippet, 320)})
    results.sort(key=lambda item: (-item["score"], item["title"]))
    return results[: max(1, limit)]


def format_results(results: list[dict[str, Any]], query: str, total: int) -> str:
    lines = [f"# Experience Recall: {query}", f"Indexed docs: {total}", ""]
    if not results:
        lines.append("No matches.")
        return "\n".join(lines)
    lines.append("| # | Kind | Title | Score | Source | Snippet |")
    lines.append("|---|---|---|---|---|---|")
    for index, item in enumerate(results, 1):
        lines.append(
            "| {n} | {kind} | {title} | {score} | {source} | {snippet} |".format(
                n=index,
                kind=item["kind"],
                title=clip(item["title"], 100).replace("|", "\\|"),
                score=item["score"],
                source=clip(item["source"], 100).replace("|", "\\|"),
                snippet=clip(item["snippet"], 180).replace("|", "\\|"),
            )
        )
    return "\n".join(lines)


def cmd_search(args: argparse.Namespace) -> int:
    root = Path(args.root).expanduser().resolve()
    docs = collect_docs(root, box=args.box)
    results = search(docs, args.query, args.limit, kind=args.kind, family=args.family)
    if args.json:
        print(json.dumps({"query": args.query, "indexed": len(docs), "results": results}, ensure_ascii=False, indent=2))
    elif args.stats:
        counts = Counter(doc["kind"] for doc in docs)
        print(f"root: {root}")
        print(f"docs: {len(docs)}")
        for kind, count in sorted(counts.items()):
            print(f"- {kind}: {count}")
    else:
        print(format_results(results, args.query, len(docs)))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    root = Path(tempfile.mkdtemp(prefix="recall-selftest-"))
    try:
        team = root / "teams" / "g-01"
        (team / ".pi-board").mkdir(parents=True)
        board = {
            "version": 2,
            "goal": "find SSTI",
            "memory": [
                {
                    "id": "m001",
                    "kind": "fact",
                    "title": "Flask app",
                    "summary": "name parameter is reflected",
                    "evidence": "response contains hello <name>",
                }
            ],
            "ideas": [{"id": "i001", "status": "testing", "content": "try Jinja SSTI", "result": "{{7*7}} reflected"}],
        }
        (team / ".pi-board" / "board.json").write_text(json.dumps(board), encoding="utf-8")
        (team / "trace.jsonl").write_text(
            "\n".join(
                json.dumps(row)
                for row in [
                    {"ts": "2026-01-01T00:00:00+00:00", "event": "tool_call", "session": "s1", "tool": "curl", "args_preview": "GET /?name=test"},
                    {"ts": "2026-01-01T00:00:01+00:00", "event": "tool_result", "session": "s1", "tool": "curl", "preview": "Hello test"},
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        conn = sqlite3.connect(team / "findings.db")
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, title TEXT, status TEXT, severity TEXT, evidence TEXT, request TEXT, response TEXT, notes TEXT, updated_at TEXT)")
        conn.execute("INSERT INTO findings VALUES (1,'SQL injection in login','verified','high','302 /admin','POST /login','302','','2026-01-01T00:00:00+00:00')")
        conn.commit()
        conn.close()
        (team / "notes.md").write_text("JWT key confusion might work\nFlask session cookie", encoding="utf-8")
        docs = collect_docs(root)
        assert any(doc["kind"] == "board" for doc in docs)
        assert any(doc["kind"] == "trace" for doc in docs)
        assert any(doc["kind"] == "finding" for doc in docs)
        results = search(docs, "SSTI Flask", 10)
        assert results and results[0]["kind"] in ("board", "trace", "note")
        results2 = search(docs, "SQL injection login", 10, kind="finding")
        assert results2 and results2[0]["id"] == "F001"
        print("PASS: recall selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Keyword + TF-IDF recall over Pi boards/traces/findings")
    p.add_argument("--root", default=str(Path.home() / ".pi" / "agent"))
    p.add_argument("--query")
    p.add_argument("--box")
    p.add_argument("--kind", choices=["board", "trace", "finding", "note", "plan"])
    p.add_argument("--family")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--json", action="store_true")
    p.add_argument("--stats", action="store_true")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    if args.command == "selftest":
        return cmd_selftest(args)
    if not args.query:
        print("recall: --query is required", file=sys.stderr)
        return 2
    try:
        return cmd_search(args)
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
