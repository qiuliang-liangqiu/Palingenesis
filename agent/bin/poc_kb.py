#!/usr/bin/env python3
"""poc_kb.py - local full-text PoC/CTF knowledge base.

Indexes local, generic knowledge only:
  - skills/ctf/**/*.md (the 180-file CTF pack)
  - ctf-web/payload-index.jsonl (structured payloads)

It never indexes previous evaluation runs, teams/*, analysis/, sessions/ or
flags. Safe for cleanroom use.

Commands:
  python poc_kb.py build [--root DIR ...]
  python poc_kb.py search "ssti jinja" [--domain ctf-web] [--limit 8] [--json]
  python poc_kb.py get ctf-web/sql-injection.md
  python poc_kb.py stats [--json]
  python poc_kb.py selftest
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_ROOTS = [Path.home() / ".pi" / "agent" / "skills" / "ctf"]
DEFAULT_DB = Path.home() / ".pi" / "agent" / "kb" / "poc-kb.sqlite"
MAX_BODY = 300_000


def db_path(raw: str | None) -> Path:
    if raw:
        return Path(raw).expanduser()
    env = os.environ.get("PI_POC_KB", "").strip()
    return Path(env).expanduser() if env else DEFAULT_DB


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE IF NOT EXISTS docs (id INTEGER PRIMARY KEY, path TEXT UNIQUE NOT NULL, domain TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, mtime REAL NOT NULL)"
    )
    conn.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS docs_fts USING fts5(path, domain, title, body, content='docs', content_rowid='id')"
    )
    return conn


def discover(root: Path) -> list[Path]:
    if not root.exists():
        return []
    return sorted(
        p for p in root.rglob("*.md")
        if p.is_file() and not any(part.startswith(".") for part in p.relative_to(root).parts)
    )


def domain_of(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root).parts
        return rel[0] if rel else "root"
    except ValueError:
        return "root"


def title_of(text: str, path: Path) -> str:
    for line in text.splitlines()[:20]:
        if line.startswith("# "):
            return line[2:].strip()
    return path.stem


def iter_payloads(root: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for path in root.rglob("payload-index.jsonl"):
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(item, dict):
                    out.append(item)
        except OSError:
            pass
    return out


def build(roots: list[Path], path: Path) -> dict[str, Any]:
    conn = connect(path)
    try:
        conn.execute("DELETE FROM docs_fts")
        conn.execute("DELETE FROM docs")
        inserted = 0
        for root in roots:
            for file in discover(root):
                try:
                    text = file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                rel = file.relative_to(root).as_posix()
                title = title_of(text, file)
                domain = domain_of(file, root)
                conn.execute(
                    "INSERT OR REPLACE INTO docs(path,domain,title,body,mtime) VALUES(?,?,?,?,?)",
                    (rel, domain, title, text[:MAX_BODY], file.stat().st_mtime),
                )
                inserted += 1
            for item in iter_payloads(root):
                key = str(item.get("id") or item.get("name") or hashlib.sha1(json.dumps(item, sort_keys=True).encode()).hexdigest()[:12])
                body = json.dumps(item, ensure_ascii=False, indent=2)
                conn.execute(
                    "INSERT OR REPLACE INTO docs(path,domain,title,body,mtime) VALUES(?,?,?,?,?)",
                    (f"payload:{key}", "payload", str(item.get("name") or item.get("id") or key), body, time.time()),
                )
                inserted += 1
        conn.execute("INSERT INTO docs_fts(docs_fts) VALUES('rebuild')")
        conn.commit()
        return {"db": str(path), "docs": inserted, "roots": [str(r) for r in roots]}
    finally:
        conn.close()


def fts_query(query: str) -> str:
    terms = re.findall(r"[\w\u4e00-\u9fff]{2,}", query)
    # Keep short Latin terms like "xss" too.
    terms += re.findall(r"\b[a-zA-Z]{2,3}\b", query)
    terms = list(dict.fromkeys(terms))
    return " OR ".join(f'"{t}"' for t in terms) if terms else ""


def search(path: Path, query: str, domain: str | None, limit: int) -> list[dict[str, Any]]:
    conn = connect(path)
    try:
        q = fts_query(query)
        rows: list[sqlite3.Row] = []
        if q:
            sql = (
                "SELECT d.path, d.domain, d.title, "
                "snippet(docs_fts, 3, '…', '…', 18, 40) AS snippet, bm25(docs_fts) AS rank "
                "FROM docs_fts JOIN docs d ON d.id = docs_fts.rowid WHERE docs_fts MATCH ?"
            )
            params: list[Any] = [q]
            if domain:
                sql += " AND d.domain = ?"
                params.append(domain)
            sql += " ORDER BY rank LIMIT ?"
            params.append(limit)
            try:
                rows = conn.execute(sql, params).fetchall()
            except sqlite3.OperationalError:
                rows = []
        if not rows:
            like = f"%{query}%"
            sql = "SELECT path, domain, title, substr(body,1,400) AS snippet, 0 AS rank FROM docs WHERE (title LIKE ? OR body LIKE ?)"
            params = [like, like]
            if domain:
                sql += " AND domain = ?"
                params.append(domain)
            sql += " LIMIT ?"
            params.append(limit)
            rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def get(path: Path, rel: str, max_chars: int) -> dict[str, Any] | None:
    conn = connect(path)
    try:
        row = conn.execute("SELECT path,domain,title,body FROM docs WHERE path=?", (rel,)).fetchone()
        if not row:
            row = conn.execute("SELECT path,domain,title,body FROM docs WHERE path LIKE ? LIMIT 1", (f"%{rel}%",)).fetchone()
        if not row:
            return None
        body = str(row["body"])
        return {"path": row["path"], "domain": row["domain"], "title": row["title"], "body": body[:max_chars], "chars": len(body)}
    finally:
        conn.close()


def stats(path: Path) -> dict[str, Any]:
    conn = connect(path)
    try:
        total = conn.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
        domains = {row[0]: row[1] for row in conn.execute("SELECT domain, COUNT(*) FROM docs GROUP BY domain")}
        return {"db": str(path), "docs": total, "domains": domains}
    finally:
        conn.close()


def cmd_build(args: argparse.Namespace) -> int:
    roots = [Path(x).expanduser() for x in (args.root or [str(r) for r in DEFAULT_ROOTS])]
    out = build(roots, db_path(args.db))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    path = db_path(args.db)
    if not path.exists():
        print(f"poc_kb: db not found: {path}; run build", file=sys.stderr)
        return 2
    rows = search(path, args.query, args.domain, max(1, args.limit))
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for row in rows:
            print(f"[{row.get('domain')}] {row.get('path')} — {row.get('title')}")
            print(f"  {row.get('snippet','')}")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    row = get(db_path(args.db), args.path, max(1, args.max_chars))
    if not row:
        print(f"poc_kb: not found: {args.path}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(row, ensure_ascii=False, indent=2))
    else:
        print(f"{row['path']} — {row['title']} ({row['chars']} chars)")
        print(row["body"])
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    data = stats(db_path(args.db))
    print(json.dumps(data, ensure_ascii=False, indent=2) if args.json else f"{data['docs']} docs in {data['db']}\n" + "\n".join(f"- {k}: {v}" for k, v in sorted(data["domains"].items())))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    root = Path(tempfile.mkdtemp(prefix="poc-kb-selftest-"))
    try:
        (root / "ctf-web").mkdir()
        (root / "ctf-web" / "ssti.md").write_text("# SSTI\nUse {{7*7}} and Jinja2 payloads.\n", encoding="utf-8")
        (root / "ctf-web" / "payload-index.jsonl").write_text(json.dumps({"id": "ssti-01", "name": "Jinja SSTI", "payload": "{{7*7}}"}) + "\n", encoding="utf-8")
        db = root / "kb.sqlite"
        out = build([root], db)
        assert out["docs"] == 2
        rows = search(db, "SSTI Jinja", None, 5)
        assert rows
        row = get(db, "ctf-web/ssti.md", 1000)
        assert row and "7*7" in row["body"]
        print("PASS: poc_kb selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Local generic CTF/PoC full-text KB")
    p.add_argument("--db")
    sub = p.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--root", action="append", default=[])
    s = sub.add_parser("search")
    s.add_argument("query")
    s.add_argument("--domain")
    s.add_argument("--limit", type=int, default=8)
    s.add_argument("--json", action="store_true")
    g = sub.add_parser("get")
    g.add_argument("path")
    g.add_argument("--max-chars", type=int, default=12000)
    g.add_argument("--json", action="store_true")
    st = sub.add_parser("stats")
    st.add_argument("--json", action="store_true")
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
    if args.command == "search":
        return cmd_search(args)
    if args.command == "get":
        return cmd_get(args)
    if args.command == "stats":
        return cmd_stats(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
