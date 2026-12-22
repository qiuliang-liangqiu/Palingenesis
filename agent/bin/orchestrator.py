#!/usr/bin/env python3
"""SQLite WAL orchestrator for the TSecBench ecosystem.

Primary queue/lease store for work_items (single-writer SQLite), with WAL +
busy_timeout so multiple helper processes can read safely.  Commands read a
single JSON object from stdin and print JSON on stdout.

    python3 bin/orchestrator.py work-list       < {"code":"a-01"}
    python3 bin/orchestrator.py work-replace    < {"code":"a-01","items":[...]}
    python3 bin/orchestrator.py work-reap       < {"grace":30}
    python3 bin/orchestrator.py daemon          < {"grace":30,"interval":5}
    python3 bin/orchestrator.py status
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

WORK = Path(os.environ.get("TBENCH_WORK_DIR") or "/work")
DB_PATH = Path(os.environ.get("TBENCH_ORCH_DB") or (WORK / "orchestrator.db"))


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=8000")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS work_items (
            id TEXT PRIMARY KEY,
            code TEXT NOT NULL,
            status TEXT NOT NULL,
            data TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_work_items_code_status
            ON work_items(code, status);
        CREATE TABLE IF NOT EXISTS facts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL,
            ts REAL NOT NULL,
            kind TEXT NOT NULL,
            status TEXT NOT NULL,
            data TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_facts_code_ts ON facts(code, ts);
        CREATE TABLE IF NOT EXISTS coverage (
            code TEXT NOT NULL,
            method TEXT NOT NULL,
            status TEXT NOT NULL,
            data TEXT NOT NULL,
            updated_at REAL NOT NULL,
            PRIMARY KEY(code, method)
        );
        CREATE TABLE IF NOT EXISTS egress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            code TEXT,
            host TEXT,
            path TEXT,
            status INTEGER,
            bytes INTEGER
        );
        """
    )
    conn.commit()
    return conn


def _payload() -> dict:
    raw = sys.stdin.read()
    if not raw.strip():
        return {}
    try:
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _dump(obj) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")


def work_list(payload: dict) -> dict:
    code = str(payload.get("code") or "").strip()
    conn = connect()
    try:
        if code:
            rows = conn.execute(
                "SELECT data FROM work_items WHERE code=? ORDER BY updated_at ASC, id ASC",
                (code,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT data FROM work_items ORDER BY updated_at ASC, id ASC").fetchall()
        out = []
        for (raw,) in rows:
            try:
                out.append(json.loads(raw))
            except Exception:
                continue
        return {"ok": True, "items": out}
    finally:
        conn.close()


def work_replace(payload: dict) -> dict:
    code = str(payload.get("code") or "").strip()
    items = payload.get("items") or []
    if not code or not isinstance(items, list):
        return {"ok": False, "error": "code and items[] required"}
    conn = connect()
    try:
        now = time.time()
        with conn:
            conn.execute("DELETE FROM work_items WHERE code=?", (code,))
            for it in items:
                if not isinstance(it, dict) or not it.get("id"):
                    continue
                jid = str(it.get("id"))
                status = str(it.get("status") or "queued")
                data = json.dumps(it, ensure_ascii=False)
                conn.execute(
                    "INSERT OR REPLACE INTO work_items(id, code, status, data, updated_at) VALUES(?,?,?,?,?)",
                    (jid, code, status, data, now),
                )
        return {"ok": True, "count": len(items)}
    finally:
        conn.close()


def work_reap(payload: dict) -> dict:
    grace = float(payload.get("grace") if payload.get("grace") is not None else 30.0)
    now = time.time()
    conn = connect()
    reaped = 0
    try:
        rows = conn.execute(
            "SELECT id, code, data FROM work_items WHERE status='running'"
        ).fetchall()
        with conn:
            for jid, code, raw in rows:
                try:
                    it = json.loads(raw)
                except Exception:
                    continue
                lease = float(it.get("lease_until") or 0)
                if lease and now > lease + grace:
                    it["status"] = "stale"
                    it["result"] = it.get("result") or "lease expired (orchestrator reap)"
                    it["updated_at"] = now
                    conn.execute(
                        "UPDATE work_items SET status=?, data=?, updated_at=? WHERE id=?",
                        ("stale", json.dumps(it, ensure_ascii=False), now, jid),
                    )
                    reaped += 1
        return {"ok": True, "reaped": reaped}
    finally:
        conn.close()


def status() -> dict:
    conn = connect()
    try:
        work = conn.execute(
            "SELECT code, status, COUNT(*) FROM work_items GROUP BY code, status ORDER BY code, status"
        ).fetchall()
        facts = conn.execute("SELECT COUNT(*) FROM facts").fetchone()[0]
        cov = conn.execute("SELECT COUNT(*) FROM coverage").fetchone()[0]
        eg = conn.execute("SELECT COUNT(*) FROM egress").fetchone()[0]
        return {
            "ok": True,
            "db": str(DB_PATH),
            "work_items": [{"code": c, "status": s, "count": n} for c, s, n in work],
            "facts": facts,
            "coverage": cov,
            "egress": eg,
        }
    finally:
        conn.close()


def fact_append(payload: dict) -> dict:
    code = str(payload.get("code") or "").strip()
    fact = payload.get("fact")
    if not code or not isinstance(fact, dict):
        return {"ok": False, "error": "code and fact{} required"}
    now = float(fact.get("ts") or time.time())
    kind = str(fact.get("kind") or "primitive")
    st = str(fact.get("status") or "confirmed")
    conn = connect()
    try:
        with conn:
            conn.execute(
                "INSERT INTO facts(code, ts, kind, status, data) VALUES(?,?,?,?,?)",
                (code, now, kind, st, json.dumps(fact, ensure_ascii=False)),
            )
        return {"ok": True}
    finally:
        conn.close()


def coverage_replace(payload: dict) -> dict:
    code = str(payload.get("code") or "").strip()
    cov = payload.get("coverage")
    if not code or not isinstance(cov, dict):
        return {"ok": False, "error": "code and coverage{} required"}
    now = time.time()
    conn = connect()
    try:
        methods = cov.get("methods") if isinstance(cov, dict) else {}
        if not isinstance(methods, dict):
            methods = {}
        with conn:
            conn.execute("DELETE FROM coverage WHERE code=?", (code,))
            for m, e in methods.items():
                if not isinstance(e, dict):
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO coverage(code, method, status, data, updated_at) VALUES(?,?,?,?,?)",
                    (code, str(m), str(e.get("status") or "unknown"), json.dumps(e, ensure_ascii=False), now),
                )
        return {"ok": True, "count": len(methods)}
    finally:
        conn.close()


def daemon(payload: dict) -> int:
    grace = float(payload.get("grace") if payload.get("grace") is not None else 30.0)
    interval = max(1.0, float(payload.get("interval") or 5.0))
    while True:
        try:
            work_reap({"grace": grace})
        except Exception as exc:  # keep daemon alive
            print(f"[orchestrator] reap error: {exc}", file=sys.stderr, flush=True)
        time.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="TSecBench SQLite orchestrator")
    ap.add_argument("cmd", choices=[
        "work-list", "work-replace", "work-reap", "status",
        "fact-append", "coverage-replace", "daemon",
    ])
    a = ap.parse_args(argv)
    if a.cmd == "status":
        _dump(status())
        return 0
    if a.cmd == "daemon":
        return daemon(_payload())
    payload = _payload()
    try:
        if a.cmd == "work-list":
            res = work_list(payload)
        elif a.cmd == "work-replace":
            res = work_replace(payload)
        elif a.cmd == "work-reap":
            res = work_reap(payload)
        elif a.cmd == "fact-append":
            res = fact_append(payload)
        elif a.cmd == "coverage-replace":
            res = coverage_replace(payload)
        else:
            res = {"ok": False, "error": "unknown command"}
    except Exception as exc:
        res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    _dump(res)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
