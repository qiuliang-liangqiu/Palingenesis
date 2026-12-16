#!/usr/bin/env python3
"""worker_result.py - parse and commit the fixed worker result protocol.

Protocol lines (case-insensitive):

  RESULT: <one-line conclusion>
  NEXT: <next action>
  CRITICAL: key=value          (repeatable)
  EVIDENCE: <path or one-line evidence>  (repeatable)
  CREDENTIAL: <reference or user:secret> (never committed to board)

Examples:
  python worker_result.py --file teams/g-01/worker-abc.md --json
  python worker_result.py --file ... --dir teams/g-01 --commit --source g-01:job
  python worker_result.py selftest
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

BIN = Path(__file__).resolve().parent
BOARD = BIN / "board.py"
LINE_RE = re.compile(r"^(RESULT|NEXT|CRITICAL|EVIDENCE|CREDENTIAL)\s*:\s*(.*)$", re.I)
KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*)$")
MAX_FIELD = 12000


def parse(text: str) -> dict[str, Any]:
    fields: dict[str, list[str]] = {"RESULT": [], "NEXT": [], "CRITICAL": [], "EVIDENCE": [], "CREDENTIAL": []}
    last: str | None = None
    for raw in text.replace("\r\n", "\n").splitlines():
        line = raw.rstrip()
        m = LINE_RE.match(line)
        if m:
            last = m.group(1).upper()
            fields[last].append(m.group(2).strip())
            continue
        if last and line.startswith((" ", "\t")) and line.strip():
            fields[last][-1] = (fields[last][-1] + " " + line.strip()).strip()

    critical: dict[str, str] = {}
    for item in fields["CRITICAL"]:
        m = KEY_RE.match(item)
        if m:
            critical[m.group(1)] = m.group(2).strip()

    result = {
        "result": fields["RESULT"][-1].strip() if fields["RESULT"] else "",
        "next": fields["NEXT"][-1].strip() if fields["NEXT"] else "",
        "critical": critical,
        "evidence": fields["EVIDENCE"],
        "credential_refs": [item for item in fields["CREDENTIAL"] if item],
        "has_protocol": bool(fields["RESULT"] or fields["NEXT"]),
        "raw_fields": fields,
    }
    return result


def clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def board_commit(box: Path, parsed: dict[str, Any], source: str) -> tuple[bool, str]:
    board_dir = box / ".pi-board"
    board_dir.mkdir(parents=True, exist_ok=True)
    result = parsed.get("result") or ""
    nxt = parsed.get("next") or ""
    evidence_lines = list(parsed.get("evidence") or [])
    critical = parsed.get("critical") or {}
    summary = clip(result or nxt, 600)
    if not summary:
        return False, "no RESULT/NEXT"
    # CREDENTIAL is intentionally excluded from durable evidence.
    evidence = "\n".join(
        [
            f"RESULT: {result}",
            f"NEXT: {nxt}",
            *[f"CRITICAL {k}={v}" for k, v in critical.items()],
            *[f"EVIDENCE: {line}" for line in evidence_lines],
        ]
    ).strip()[:10000]
    title = "Worker result"
    cmd = [
        sys.executable,
        str(BOARD),
        "--board",
        str(board_dir),
        "memory",
        "add",
        "--kind",
        "fact",
        "--title",
        title,
        "--summary",
        summary,
        "--evidence",
        evidence,
        "--source",
        source or "worker",
        "--upsert",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return proc.returncode == 0, (proc.stdout or proc.stderr or "").strip()
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def cmd_run(args: argparse.Namespace) -> int:
    if args.file:
        text = Path(args.file).expanduser().read_text(encoding="utf-8", errors="replace")
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        print("worker_result: --file or stdin is required", file=sys.stderr)
        return 2
    parsed = parse(text)
    if args.strict:
        missing = [name for name in ("result", "next") if not parsed.get(name)]
        if missing:
            print(f"worker_result: missing {', '.join(missing)} (strict)", file=sys.stderr)
            return 2
    committed = False
    message = ""
    if args.commit:
        if not args.dir:
            print("worker_result: --dir is required with --commit", file=sys.stderr)
            return 2
        box = Path(args.dir).expanduser().resolve()
        if not box.exists():
            print(f"worker_result: box not found: {box}", file=sys.stderr)
            return 2
        committed, message = board_commit(box, parsed, args.source or box.name)
    out = {
        "ok": True,
        "result": parsed["result"],
        "next": parsed["next"],
        "critical": parsed["critical"],
        "evidence": parsed["evidence"],
        "credential_refs": parsed["credential_refs"],
        "committed": committed,
        "message": message,
        "source": args.source,
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"RESULT: {parsed['result'] or '-'}")
        print(f"NEXT: {parsed['next'] or '-'}")
        for k, v in parsed["critical"].items():
            print(f"CRITICAL: {k}={v}")
        for item in parsed["evidence"]:
            print(f"EVIDENCE: {item}")
        if parsed["credential_refs"]:
            print(f"CREDENTIAL refs: {len(parsed['credential_refs'])} (not committed)")
        if args.commit:
            print(f"board: {'ok' if committed else 'skipped/failed'} {message}".strip())
    if args.commit and not committed:
        return 3
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    text = """RESULT: SSTI confirmed with {{7*7}} -> 49
NEXT: verify RCE via config access
CRITICAL: target=127.0.0.1:8080
EVIDENCE: /tmp/req.txt
CREDENTIAL: cred://test/admin
"""
    parsed = parse(text)
    assert "SSTI" in parsed["result"]
    assert parsed["critical"]["target"] == "127.0.0.1:8080"
    assert parsed["credential_refs"] == ["cred://test/admin"]
    root = Path(tempfile.mkdtemp(prefix="worker-result-selftest-"))
    try:
        box = root / "g-01"
        box.mkdir()
        ns = argparse.Namespace(file=None, dir=str(box), commit=True, source="selftest", strict=True, json=False)
        # write temp file and run parser path
        f = root / "worker.md"
        f.write_text(text, encoding="utf-8")
        ns.file = str(f)
        old = sys.stdin
        try:
            sys.stdin = open("/dev/null", "r", encoding="utf-8")
        except OSError:
            pass
        try:
            rc = cmd_run(ns)
        finally:
            sys.stdin = old
        assert rc == 0
        board = json.loads((box / ".pi-board" / "board.json").read_text(encoding="utf-8"))
        assert board["memory"] and "SSTI" in board["memory"][0]["summary"]
        # CREDENTIAL must not be in durable evidence
        assert "cred://test/admin" not in board["memory"][0]["evidence"]
        print("PASS: worker_result selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Parse/commit RESULT/NEXT/CRITICAL/EVIDENCE protocol")
    p.add_argument("--file")
    p.add_argument("--dir", help="box dir for --commit")
    p.add_argument("--source", default="")
    p.add_argument("--commit", action="store_true")
    p.add_argument("--strict", action="store_true")
    p.add_argument("--json", action="store_true")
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
    return cmd_run(args)


if __name__ == "__main__":
    raise SystemExit(main())
