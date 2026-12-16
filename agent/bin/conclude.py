#!/usr/bin/env python3
"""conclude.py - preserve partial facts before closing/abandoning a box.

Cairn's `bootstrap_conclude` / explore conclude writes a fact even when the
main phase times out. This is the local equivalent: deterministic, no model
call, no platform API.

It writes:
  <box>/conclude.md
  board memory note: "Conclude: <reason>" with the summary + evidence

Examples:
  python conclude.py --dir teams/g-01 --reason "stall 15m"
  python conclude.py --dir teams/g-01 --reason "close" --json
"""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

BIN = Path(__file__).resolve().parent
BOARD = BIN / "board.py"
MAX_EVIDENCE = 12000
MAX_LINES = 24


def clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def read_text(path: Path, limit: int = MAX_EVIDENCE) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def collect(box: Path) -> tuple[str, str, list[str]]:
    """Return (all_evidence, concise_summary, key_lines)."""
    files: list[Path] = []
    for name in ("triage.txt", "notes.md", "lead-plan.md", "verified.md"):
        p = box / name
        if p.exists():
            files.append(p)
    for pattern in ("candidates-*.md", "worker-*.md", "result-*.md", "conclude.md"):
        files.extend(sorted(box.glob(pattern)))
    # trace: only compact events, not full logs
    trace = box / "trace.jsonl"
    trace_lines: list[str] = []
    if trace.exists():
        try:
            for line in trace.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                kind = event.get("event")
                if kind == "tool_call":
                    trace_lines.append(f"tool {event.get('tool')} {event.get('args_preview', '')}")
                elif kind == "tool_result" and event.get("preview"):
                    trace_lines.append(f"result {event.get('tool')} {event.get('preview')}")
                elif kind == "flag_candidate" and event.get("value"):
                    trace_lines.append(f"flag candidate {event.get('value')}")
        except OSError:
            pass
    parts: list[str] = []
    for path in files:
        text = read_text(path)
        if text.strip():
            parts.append(f"## {path.name}\n{text}")
    if trace_lines:
        parts.append("## trace tail\n" + "\n".join(trace_lines[-120:]))
    evidence = "\n\n".join(parts).strip()
    if not evidence:
        return "", "", []

    # Key lines: explicit facts, endpoints, exclusions, and next steps.
    key_re = re.compile(
        r"(?:^|[^a-z])(?:fact|evidence|found|confirmed|port|version|banner|endpoint|"
        r"credential|token|password|shell|flag|rce|ssti|sqli|ssrf|xxe|lfi|uaf|"
        r"failed|blocked|waf|excluded|not vulnerable|no |next|todo|next step|"
        r"已确认|已排除|失败|端口|路径|版本|下一步)",
        re.I,
    )
    lines: list[str] = []
    seen: set[str] = set()
    for raw in evidence.splitlines():
        line = " ".join(raw.strip().split())
        if len(line) < 6 or len(line) > 300:
            continue
        if not key_re.search(line):
            continue
        key = line.lower()
        if key in seen:
            continue
        seen.add(key)
        lines.append(line)
        if len(lines) >= MAX_LINES:
            break
    summary = " | ".join(clip(line, 160) for line in lines[:6]) if lines else clip(evidence, 500)
    return evidence, summary, lines


def build_conclude(box: Path, reason: str, evidence: str, summary: str, key_lines: list[str]) -> str:
    lines = [
        f"# Conclude: {reason}",
        "",
        f"- box: {box}",
        f"- generated: {__import__('datetime').datetime.now().astimezone().isoformat(timespec='seconds')}",
        "",
        "## Key observations",
    ]
    if key_lines:
        lines.extend(f"- {clip(line, 240)}" for line in key_lines[:MAX_LINES])
    else:
        lines.append("- (no structured key lines; see evidence)")
    lines.extend(["", "## Summary", "", summary or "(none)", "", "## Evidence", "", evidence[:MAX_EVIDENCE] or "(none)"])
    return "\n".join(lines)


def write_board(box: Path, reason: str, summary: str, evidence: str) -> tuple[bool, str]:
    board_dir = box / ".pi-board"
    board_dir.mkdir(parents=True, exist_ok=True)
    board_file = board_dir / "board.json"
    title = "Conclude"
    # Evidence goes to board memory; title/summary stay short.
    cmd = [
        sys.executable,
        str(BOARD),
        "--board",
        str(board_dir),
        "memory",
        "add",
        "--kind",
        "note",
        "--title",
        title,
        "--summary",
        clip(f"{reason}: {summary}", 600),
        "--evidence",
        evidence[:10000],
        "--source",
        "conclude",
        "--upsert",
    ]
    try:
        import subprocess

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if proc.returncode == 0:
            return True, (proc.stdout or "").strip()
        # duplicate/ cap are non-fatal; keep conclude.md
        return False, (proc.stderr or proc.stdout or "").strip()
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def cmd_run(args: argparse.Namespace) -> int:
    box = Path(args.dir).expanduser().resolve()
    if not box.exists():
        print(f"conclude: box not found: {box}", file=sys.stderr)
        return 2
    evidence, summary, key_lines = collect(box)
    if not evidence:
        if args.json:
            print(json.dumps({"ok": False, "reason": "no artifacts", "box": str(box)}, ensure_ascii=False))
        else:
            print("conclude: no artifacts; skipped")
        return 0
    text = build_conclude(box, args.reason, evidence, summary, key_lines)
    out = box / "conclude.md"
    out.write_text(text + "\n", encoding="utf-8")
    board_ok, board_msg = (False, "")
    if not args.no_board:
        board_ok, board_msg = write_board(box, args.reason, summary, evidence)
    result = {
        "ok": True,
        "box": str(box),
        "reason": args.reason,
        "conclude": str(out),
        "evidence_chars": len(evidence),
        "key_lines": len(key_lines),
        "board": board_ok,
        "board_message": board_msg,
    }
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"conclude: {out} ({len(evidence)} chars, {len(key_lines)} key lines)")
        print(f"board: {'ok' if board_ok else 'skipped/failed'} {board_msg}".strip())
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    root = Path(tempfile.mkdtemp(prefix="conclude-selftest-"))
    try:
        box = root / "g-01"
        box.mkdir()
        (box / "notes.md").write_text(
            "# notes\n- fact: 80/tcp nginx 1.24\n- fact: /login returns 200\n- failed: SQLi blocked by WAF\n- next: try SSTI in name\n",
            encoding="utf-8",
        )
        (box / "trace.jsonl").write_text(
            json.dumps({"event": "flag_candidate", "value": "flag{feedface}", "tool": "bash"}) + "\n",
            encoding="utf-8",
        )
        evidence, summary, lines = collect(box)
        assert "nginx" in evidence and lines
        text = build_conclude(box, "test", evidence, summary, lines)
        assert "Conclude: test" in text and "nginx" in text
        print("PASS: conclude selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Preserve partial facts before closing a box")
    p.add_argument("--dir", default=".", help="box directory (default: cwd)")
    p.add_argument("--reason", default="close")
    p.add_argument("--no-board", action="store_true")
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
