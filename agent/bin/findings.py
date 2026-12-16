#!/usr/bin/env python3
"""findings.py - evidence-gated findings DB + handoff for one box/engagement.

Distilled from pentest-ai-agents (findings.sh / handoff.sh) and Shannon's
"no exploit, no report" rule:

  candidate -> verified only with evidence
  candidate -> false-positive only with a reason
  handoff includes verified findings + open candidates + next actions

Zero dependencies; SQLite is stdlib. Default location:

  ./.pi-findings/findings.db
  TEAM_BOX_DIR/findings.db (team workers)
  cwd under ~/.pi/agent/teams/<code> -> <cwd>/findings.db
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from fingerprint import build as fingerprint_build
except Exception:  # pragma: no cover
    fingerprint_build = None

STATUSES = ("candidate", "verified", "false-positive")
SEVERITIES = ("info", "low", "medium", "high", "critical")
MAX_FIELD = 20000


class FindingsError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def resolve_db_path(raw: str | None) -> Path:
    if raw:
        p = Path(raw).expanduser()
    else:
        env = os.environ.get("PI_FINDINGS_DB", "").strip()
        if env:
            p = Path(env).expanduser()
        else:
            box_dir = (os.environ.get("TEAM_BOX_DIR") or os.environ.get("PI_BOX_DIR") or "").strip()
            if box_dir:
                p = Path(box_dir).expanduser() / "findings.db"
            else:
                cwd = Path.cwd()
                teams_root = (Path.home() / ".pi" / "agent" / "teams").resolve()
                with contextlib.suppress(ValueError):
                    if cwd.resolve().is_relative_to(teams_root):
                        p = cwd / "findings.db"
                        return p
                p = cwd / ".pi-findings" / "findings.db"
    return p if p.suffix.lower() == ".db" else p / "findings.db"


def connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    with contextlib.suppress(sqlite3.DatabaseError):
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            status TEXT NOT NULL,
            severity TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT '',
            request TEXT NOT NULL DEFAULT '',
            response TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    cols = {row[1] for row in conn.execute("PRAGMA table_info(findings)")}
    for column in ("family", "playbook", "fingerprint"):
        if column not in cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
    conn.commit()
    return conn


def meta_get(conn: sqlite3.Connection, key: str, default: str = "") -> str:
    row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return str(row["value"]) if row else default


def meta_set(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def fmt_id(value: int | str) -> str:
    if isinstance(value, int):
        return f"F{value:03d}"
    text = str(value).strip().upper()
    if text.startswith("F"):
        text = text[1:]
    try:
        return f"F{int(text):03d}"
    except ValueError:
        return str(value)


def find_id(conn: sqlite3.Connection, raw: str) -> int:
    text = raw.strip().upper()
    if text.startswith("F"):
        text = text[1:]
    if not text.isdigit():
        raise FindingsError(f"invalid finding id: {raw}")
    row = conn.execute("SELECT id FROM findings WHERE id=?", (int(text),)).fetchone()
    if not row:
        raise FindingsError(f"finding not found: {raw}")
    return int(row["id"])


def _clip(value: str, limit: int) -> str:
    text = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def _field(value: Any) -> str:
    text = str(value or "")
    if len(text) > MAX_FIELD:
        raise FindingsError(f"field too long ({len(text)} > {MAX_FIELD})")
    return text


def finding_fingerprint(title: str, evidence: str, request: str, response: str, notes: str, family: str) -> str:
    if fingerprint_build is None:
        return ""
    text = "\n".join(str(x) for x in (title, evidence, request, response, notes, family) if x)
    fp = fingerprint_build(text, family=family or None)
    return json.dumps(fp, ensure_ascii=False, sort_keys=True)


def validate_status(status: str) -> str:
    status = status.strip().lower().replace("_", "-")
    if status not in STATUSES:
        raise FindingsError(f"invalid status {status!r}; expected {', '.join(STATUSES)}")
    return status


def validate_severity(severity: str) -> str:
    severity = severity.strip().lower()
    if severity not in SEVERITIES:
        raise FindingsError(f"invalid severity {severity!r}; expected {', '.join(SEVERITIES)}")
    return severity


def cmd_init(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        if args.name is not None:
            meta_set(conn, "name", args.name.strip())
        if args.scope is not None:
            meta_set(conn, "scope", args.scope.strip())
        meta_set(conn, "updated_at", now_iso())
        conn.commit()
        data = {key: meta_get(conn, key) for key in ("name", "scope")}
    finally:
        conn.close()
    if args.json:
        print(json.dumps({"db": str(path), **data}, ensure_ascii=False, indent=2))
    else:
        print(f"findings db: {path}")
        print(f"engagement: {data['name'] or '-'}")
        print(f"scope: {data['scope'] or '-'}")
    return 0


def cmd_add(args: argparse.Namespace, path: Path) -> int:
    status = validate_status(args.status)
    severity = validate_severity(args.severity)
    evidence = _field("\n".join(args.evidence or []))
    notes = _field(args.notes or "")
    if status == "verified" and not evidence:
        raise FindingsError("verified finding requires --evidence")
    if status == "false-positive" and not notes:
        raise FindingsError("false-positive finding requires --notes (reason)")
    title = _field(args.title).strip()
    if not title:
        raise FindingsError("title is required")
    ts = now_iso()
    family = _field(getattr(args, "family", "") or "")
    playbook = _field(getattr(args, "playbook", "") or "")
    request = _field(args.request or "")
    response = _field(args.response or "")
    fp = finding_fingerprint(title, evidence, request, response, notes, family)
    conn = connect(path)
    try:
        cur = conn.execute(
            """INSERT INTO findings(title,status,severity,evidence,request,response,notes,created_at,updated_at,family,playbook,fingerprint)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (title, status, severity, evidence, request, response, notes, ts, ts, family, playbook, fp),
        )
        conn.commit()
        fid = int(cur.lastrowid)
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    finally:
        conn.close()
    if args.json:
        print(json.dumps(dict(row), ensure_ascii=False, indent=2))
    else:
        print(f"added {fmt_id(fid)} [{status}/{severity}]: {_clip(title, 160)}")
    return 0


def cmd_update(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        fid = find_id(conn, args.finding_id)
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if not row:
            raise FindingsError(f"finding not found: {args.finding_id}")
        values: dict[str, Any] = {}
        if args.title is not None:
            values["title"] = _field(args.title).strip()
        if args.status is not None:
            values["status"] = validate_status(args.status)
        if args.severity is not None:
            values["severity"] = validate_severity(args.severity)
        if args.evidence is not None:
            values["evidence"] = _field("\n".join(args.evidence))
        if args.request is not None:
            values["request"] = _field(args.request)
        if args.response is not None:
            values["response"] = _field(args.response)
        if args.notes is not None:
            values["notes"] = _field(args.notes)
        if getattr(args, "family", None) is not None:
            values["family"] = _field(args.family)
        if getattr(args, "playbook", None) is not None:
            values["playbook"] = _field(args.playbook)
        merged = {**dict(row), **values}
        if merged["status"] == "verified" and not str(merged.get("evidence") or "").strip():
            raise FindingsError("verified finding requires evidence")
        if merged["status"] == "false-positive" and not str(merged.get("notes") or "").strip():
            raise FindingsError("false-positive finding requires notes")
        if fingerprint_build is not None:
            values["fingerprint"] = finding_fingerprint(
                str(merged.get("title") or ""),
                str(merged.get("evidence") or ""),
                str(merged.get("request") or ""),
                str(merged.get("response") or ""),
                str(merged.get("notes") or ""),
                str(merged.get("family") or ""),
            )
        values["updated_at"] = now_iso()
        assignments = ", ".join(f"{key}=?" for key in values)
        conn.execute(f"UPDATE findings SET {assignments} WHERE id=?", (*values.values(), fid))
        conn.commit()
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    finally:
        conn.close()
    if args.json:
        print(json.dumps(dict(row), ensure_ascii=False, indent=2))
    else:
        print(f"updated {fmt_id(fid)} [{row['status']}/{row['severity']}]: {_clip(row['title'], 160)}")
    return 0


def cmd_verify(args: argparse.Namespace, path: Path) -> int:
    evidence = _field("\n".join(args.evidence or []))
    if not evidence:
        raise FindingsError("verify requires --evidence")
    conn = connect(path)
    try:
        fid = find_id(conn, args.finding_id)
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        values: dict[str, Any] = {"status": "verified", "evidence": evidence, "updated_at": now_iso()}
        if args.request is not None:
            values["request"] = _field(args.request)
        if args.response is not None:
            values["response"] = _field(args.response)
        if args.notes is not None:
            values["notes"] = _field(args.notes)
        if getattr(args, "family", None) is not None:
            values["family"] = _field(args.family)
        if getattr(args, "playbook", None) is not None:
            values["playbook"] = _field(args.playbook)
        merged = {**dict(row), **values}
        if fingerprint_build is not None:
            values["fingerprint"] = finding_fingerprint(
                str(merged.get("title") or ""),
                str(merged.get("evidence") or ""),
                str(merged.get("request") or ""),
                str(merged.get("response") or ""),
                str(merged.get("notes") or ""),
                str(merged.get("family") or ""),
            )
        assignments = ", ".join(f"{key}=?" for key in values)
        conn.execute(f"UPDATE findings SET {assignments} WHERE id=?", (*values.values(), fid))
        conn.commit()
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    finally:
        conn.close()
    if args.json:
        print(json.dumps(dict(row), ensure_ascii=False, indent=2))
    else:
        print(f"verified {fmt_id(fid)}: {_clip(row['title'], 160)}")
    return 0


def cmd_false_positive(args: argparse.Namespace, path: Path) -> int:
    notes = _field(args.notes or "").strip()
    if not notes:
        raise FindingsError("false-positive requires --notes (reason)")
    conn = connect(path)
    try:
        fid = find_id(conn, args.finding_id)
        conn.execute(
            "UPDATE findings SET status='false-positive', notes=?, updated_at=? WHERE id=?",
            (notes, now_iso(), fid),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    finally:
        conn.close()
    if args.json:
        print(json.dumps(dict(row), ensure_ascii=False, indent=2))
    else:
        print(f"false-positive {fmt_id(fid)}: {_clip(notes, 160)}")
    return 0


def cmd_delete(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        fid = find_id(conn, args.finding_id)
        conn.execute("DELETE FROM findings WHERE id=?", (fid,))
        conn.commit()
    finally:
        conn.close()
    print(f"deleted {fmt_id(fid)}")
    return 0


def format_table(rows: list[sqlite3.Row]) -> str:
    if not rows:
        return "No findings."
    lines = ["| ID | Status | Family | Severity | Title | Evidence | Playbook | Updated |", "|---|---|---|---|---|---|---|---|"]
    for row in rows:
        evidence = "yes" if str(row["evidence"]).strip() else "no"
        family = str(row["family"] or "") if "family" in row.keys() else ""
        playbook = "yes" if ("playbook" in row.keys() and str(row["playbook"] or "").strip()) else "-"
        lines.append(
            "| {id} | {status} | {family} | {severity} | {title} | {evidence} | {playbook} | {updated} |".format(
                id=fmt_id(row["id"]),
                status=row["status"],
                family=_clip(family or "-", 60).replace("|", "\\|"),
                severity=row["severity"],
                title=_clip(row["title"], 100).replace("|", "\\|"),
                evidence=evidence,
                playbook=playbook,
                updated=str(row["updated_at"])[:19],
            )
        )
    return "\n".join(lines)


def cmd_list(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        sql = "SELECT * FROM findings"
        params: list[Any] = []
        clauses = []
        if args.status:
            clauses.append("status=?")
            params.append(validate_status(args.status))
        if getattr(args, "family", None):
            clauses.append("family LIKE ?")
            params.append(f"%{args.family}%")
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id"
        rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()
    if args.json:
        print(json.dumps([dict(row) for row in rows], ensure_ascii=False, indent=2))
    else:
        print(format_table(rows))
    return 0


def cmd_show(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        fid = find_id(conn, args.finding_id)
        row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    finally:
        conn.close()
    if args.json:
        print(json.dumps(dict(row), ensure_ascii=False, indent=2))
        return 0
    print(f"{fmt_id(row['id'])} [{row['status']}/{row['severity']}] {row['title']}")
    print(f"created: {row['created_at']}  updated: {row['updated_at']}")
    if "family" in row.keys() and row["family"]:
        print(f"family: {row['family']}")
    if "playbook" in row.keys() and row["playbook"]:
        print("\n## Playbook\n" + row["playbook"])
    if row["evidence"]:
        print("\n## Evidence\n" + row["evidence"])
    if row["request"]:
        print("\n## Request\n" + row["request"])
    if row["response"]:
        print("\n## Response\n" + row["response"])
    if row["notes"]:
        print("\n## Notes\n" + row["notes"])
    return 0


def cmd_search(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        like = f"%{args.query}%"
        rows = conn.execute(
            "SELECT * FROM findings WHERE title LIKE ? OR evidence LIKE ? OR notes LIKE ? OR family LIKE ? OR playbook LIKE ? ORDER BY id",
            (like, like, like, like, like),
        ).fetchall()
    finally:
        conn.close()
    if args.json:
        print(json.dumps([dict(row) for row in rows], ensure_ascii=False, indent=2))
    else:
        print(format_table(rows))
    return 0


def cmd_export(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        rows = [dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
        meta = {row["key"]: row["value"] for row in conn.execute("SELECT key,value FROM meta").fetchall()}
    finally:
        conn.close()
    print(json.dumps({"db": str(path), "meta": meta, "findings": rows}, ensure_ascii=False, indent=2))
    return 0


def build_handoff(meta: dict[str, str], rows: list[dict[str, Any]]) -> str:
    verified = [row for row in rows if row["status"] == "verified"]
    candidates = [row for row in rows if row["status"] == "candidate"]
    false_pos = [row for row in rows if row["status"] == "false-positive"]
    lines = [
        f"# Handoff: {meta.get('name') or 'engagement'}",
        "",
        f"- generated: {now_iso()}",
        f"- scope: {meta.get('scope') or '-'}",
        f"- findings: {len(rows)} total / {len(verified)} verified / {len(candidates)} candidate / {len(false_pos)} false-positive",
        "",
        "## Verified findings",
    ]
    if verified:
        for row in verified:
            lines.extend(
                [
                    f"### {fmt_id(row['id'])} [{row['severity']}] {row['title']}",
                    "",
                    f"**Family**: {row.get('family') or '-'}",
                    "",
                    "**Evidence**",
                    "",
                    row["evidence"] or "-",
                ]
            )
            if row.get("playbook"):
                lines.extend(["", "**Playbook**", "", row["playbook"]])
            if row.get("request"):
                lines.extend(["", "**Request**", "", "```http", row["request"], "```"])
            if row.get("response"):
                lines.extend(["", "**Response**", "", "```text", row["response"], "```"])
            lines.append("")
    else:
        lines.append("(none)")
        lines.append("")
    lines.append("## Open candidates")
    if candidates:
        for row in candidates:
            lines.append(f"- {fmt_id(row['id'])} [{row['severity']}] {row['title']} (family: {row.get('family') or '-'})")
    else:
        lines.append("(none)")
    lines.append("")
    lines.append("## False positives")
    if false_pos:
        for row in false_pos:
            lines.append(f"- {fmt_id(row['id'])} {row['title']}: {_clip(row['notes'], 200)}")
    else:
        lines.append("(none)")
    lines.extend(["", "## Next actions", "- Continue from the open candidates above.", "- Do not re-test verified findings without new evidence."])
    return "\n".join(lines)


def cmd_handoff(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        meta = {row["key"]: row["value"] for row in conn.execute("SELECT key,value FROM meta").fetchall()}
        rows = [dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
    finally:
        conn.close()
    text = build_handoff(meta, rows)
    out = Path(args.out).expanduser() if args.out else path.parent / "handoff.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps({"out": str(out), "text": text}, ensure_ascii=False, indent=2))
    else:
        print(f"handoff written: {out}")
        print(text)
    return 0


def cmd_check(args: argparse.Namespace, path: Path) -> int:
    conn = connect(path)
    try:
        rows = [dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY id").fetchall()]
    finally:
        conn.close()
    issues: list[str] = []
    for row in rows:
        if row["status"] == "verified" and not str(row["evidence"]).strip():
            issues.append(f"{fmt_id(row['id'])} verified without evidence")
        if row["status"] == "false-positive" and not str(row["notes"]).strip():
            issues.append(f"{fmt_id(row['id'])} false-positive without reason")
    if issues:
        print("\n".join(f"- {item}" for item in issues))
    else:
        print("OK: all findings satisfy evidence gates")
    return 1 if (args.strict and issues) else 0


def cmd_selftest(args: argparse.Namespace) -> int:
    root = Path(tempfile.mkdtemp(prefix="findings-selftest-"))
    try:
        path = root / "findings.db"
        conn = connect(path)
        try:
            meta_set(conn, "name", "test")
            meta_set(conn, "scope", "127.0.0.1")
            conn.commit()
            cur = conn.execute(
                "INSERT INTO findings(title,status,severity,evidence,request,response,notes,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                ("SQLi in /login", "candidate", "high", "", "POST /login", "", "", now_iso(), now_iso()),
            )
            fid = int(cur.lastrowid)
            conn.commit()
        finally:
            conn.close()
        # verified without evidence must fail
        try:
            conn = connect(path)
            row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
            if row["status"] == "verified" and not row["evidence"]:
                raise FindingsError("verified without evidence")
        finally:
            conn.close()
        conn = connect(path)
        try:
            conn.execute("UPDATE findings SET status='verified', evidence='curl -i ... -> 302 /admin' WHERE id=?", (fid,))
            conn.commit()
            row = conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
            assert row["status"] == "verified" and row["evidence"]
            meta = {r["key"]: r["value"] for r in conn.execute("SELECT key,value FROM meta")}
            rows = [dict(r) for r in conn.execute("SELECT * FROM findings")]
        finally:
            conn.close()
        text = build_handoff(meta, rows)
        assert "Verified findings" in text and "SQLi in /login" in text
        print("PASS: findings selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Evidence-gated findings DB + handoff")
    p.add_argument("--db", help="findings.db path (default: PI_FINDINGS_DB / TEAM_BOX_DIR / .pi-findings)")
    p.add_argument("--json", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init")
    init.add_argument("--name")
    init.add_argument("--scope")

    add = sub.add_parser("add")
    add.add_argument("--title", required=True)
    add.add_argument("--status", default="candidate", choices=STATUSES)
    add.add_argument("--severity", default="medium", choices=SEVERITIES)
    add.add_argument("--evidence", action="append", default=[])
    add.add_argument("--request", default="")
    add.add_argument("--response", default="")
    add.add_argument("--notes", default="")
    add.add_argument("--family", default="")
    add.add_argument("--playbook", default="")

    update = sub.add_parser("update")
    update.add_argument("finding_id")
    update.add_argument("--title")
    update.add_argument("--status", choices=STATUSES)
    update.add_argument("--severity", choices=SEVERITIES)
    update.add_argument("--evidence", action="append")
    update.add_argument("--request")
    update.add_argument("--response")
    update.add_argument("--notes")
    update.add_argument("--family")
    update.add_argument("--playbook")

    verify = sub.add_parser("verify")
    verify.add_argument("finding_id")
    verify.add_argument("--evidence", action="append", required=True)
    verify.add_argument("--request")
    verify.add_argument("--response")
    verify.add_argument("--notes")
    verify.add_argument("--family")
    verify.add_argument("--playbook")

    fp = sub.add_parser("false-positive")
    fp.add_argument("finding_id")
    fp.add_argument("--notes", required=True)

    delete = sub.add_parser("delete")
    delete.add_argument("finding_id")

    lst = sub.add_parser("list")
    lst.add_argument("--status", choices=STATUSES)
    lst.add_argument("--family")

    show = sub.add_parser("show")
    show.add_argument("finding_id")

    search = sub.add_parser("search")
    search.add_argument("query")

    handoff = sub.add_parser("handoff")
    handoff.add_argument("--out")

    sub.add_parser("export")
    check = sub.add_parser("check")
    check.add_argument("--strict", action="store_true")
    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    path = resolve_db_path(args.db)
    try:
        if args.command == "selftest":
            return cmd_selftest(args)
        conn = connect(path)
        conn.close()
        if args.command == "init":
            return cmd_init(args, path)
        if args.command == "add":
            return cmd_add(args, path)
        if args.command == "update":
            return cmd_update(args, path)
        if args.command == "verify":
            return cmd_verify(args, path)
        if args.command == "false-positive":
            return cmd_false_positive(args, path)
        if args.command == "delete":
            return cmd_delete(args, path)
        if args.command == "list":
            return cmd_list(args, path)
        if args.command == "show":
            return cmd_show(args, path)
        if args.command == "search":
            return cmd_search(args, path)
        if args.command == "handoff":
            return cmd_handoff(args, path)
        if args.command == "export":
            return cmd_export(args, path)
        if args.command == "check":
            return cmd_check(args, path)
    except (FindingsError, sqlite3.Error) as exc:
        print(f"findings: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
