#!/usr/bin/env python3
"""trace.py - inspect per-box trace.jsonl files written by the trace extension.

The extension writes one JSON object per line. This tool deliberately does not
log full tool outputs: it logs hashes, sizes and short previews so a trace can
be kept without turning into a second copy of the challenge.

Examples:
  python trace.py --file teams/g-01/trace.jsonl summary
  python trace.py --file teams/g-01/trace.jsonl tail -n 20
  python trace.py --file teams/g-01/trace.jsonl check --strict
  python trace.py selftest
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import shutil
import sys
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_STALL_SECONDS = 900.0


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def resolve_trace_path(raw: str | None) -> Path | None:
    if raw:
        return Path(raw).expanduser()
    env_file = os.environ.get("PI_TRACE_FILE", "").strip()
    if env_file:
        return Path(env_file).expanduser()
    env_dir = os.environ.get("PI_TRACE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser() / "trace.jsonl"
    box_dir = (os.environ.get("TEAM_BOX_DIR") or os.environ.get("PI_BOX_DIR") or "").strip()
    if box_dir:
        return Path(box_dir).expanduser() / "trace.jsonl"
    code = os.environ.get("PI_BOX_CODE", "").strip()
    if code:
        return Path.home() / ".pi" / "agent" / "teams" / code / "trace.jsonl"
    cwd = Path.cwd()
    teams_root = (Path.home() / ".pi" / "agent" / "teams").resolve()
    with contextlib.suppress(ValueError):
        if cwd.resolve().is_relative_to(teams_root):
            return cwd / "trace.jsonl"
    if os.environ.get("PI_TRACE", "").strip() in ("1", "true", "yes", "on"):
        return cwd / ".pi-trace" / "trace.jsonl"
    return None


def load_events(path: Path) -> tuple[list[dict[str, Any]], list[str]]:
    events: list[dict[str, Any]] = []
    bad: list[str] = []
    for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            bad.append(f"line {number}: {exc}")
            continue
        if isinstance(item, dict):
            events.append(item)
        else:
            bad.append(f"line {number}: not an object")
    return events, bad


def _parse_ts(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").replace("\r", " ").replace("\n", " ").split())
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def summarize(events: list[dict[str, Any]]) -> dict[str, Any]:
    event_counts: Counter[str] = Counter()
    tool_counts: Counter[str] = Counter()
    tool_errors: Counter[str] = Counter()
    call_keys: Counter[str] = Counter()
    call_labels: dict[str, str] = {}
    sessions: set[str] = set()
    models: Counter[str] = Counter()
    turns = 0
    tokens_in = 0
    tokens_out = 0
    cost = 0.0
    flags: dict[str, dict[str, Any]] = {}
    timestamps: list[float] = []
    max_gap = 0.0
    previous: float | None = None
    first_ts: str | None = None
    last_ts: str | None = None

    for item in events:
        event = str(item.get("event", "unknown"))
        event_counts[event] += 1
        ts = _parse_ts(item.get("ts"))
        if ts is not None:
            timestamps.append(ts)
            if previous is not None:
                max_gap = max(max_gap, ts - previous)
            previous = ts
            first_ts = first_ts or str(item.get("ts"))
            last_ts = str(item.get("ts"))
        if item.get("session"):
            sessions.add(str(item["session"]))
        if event == "session_start" and item.get("model"):
            models[str(item["model"])] += 1
        if event == "tool_call":
            tool = str(item.get("tool", "unknown"))
            tool_counts[tool] += 1
            key = f"{tool}|{item.get('args_hash', '')}"
            call_keys[key] += 1
            call_labels[key] = f"{tool} {_clip(item.get('args_preview'), 80)}"
        if event == "tool_result" and item.get("is_error"):
            tool_errors[str(item.get("tool", "unknown"))] += 1
        if event == "turn_end":
            turns += 1
            usage = item.get("usage") if isinstance(item.get("usage"), dict) else {}
            tokens_in += int(usage.get("input") or 0)
            tokens_out += int(usage.get("output") or 0)
            cost += float(usage.get("cost") or 0)
        if event == "flag_candidate" and item.get("value"):
            value = str(item["value"])
            flags.setdefault(value, {"count": 0, "first_tool": item.get("tool"), "first_call": item.get("call_id")})
            flags[value]["count"] += 1

    total_tool_calls = sum(tool_counts.values())
    duplicate_calls = sum(count - 1 for count in call_keys.values() if count > 1)
    top_duplicates = [
        {"call": call_labels[key], "count": count}
        for key, count in call_keys.most_common(12)
        if count > 1
    ]
    duration = (max(timestamps) - min(timestamps)) if len(timestamps) >= 2 else 0.0
    return {
        "path": None,
        "events": len(events),
        "event_counts": dict(event_counts),
        "sessions": sorted(sessions),
        "models": dict(models),
        "turns": turns,
        "tool_calls": total_tool_calls,
        "tool_errors": sum(tool_errors.values()),
        "tool_error_by_name": dict(tool_errors),
        "tool_counts": dict(tool_counts),
        "duplicate_calls": duplicate_calls,
        "duplicate_rate": (duplicate_calls / total_tool_calls) if total_tool_calls else 0.0,
        "top_duplicates": top_duplicates,
        "tokens_input": tokens_in,
        "tokens_output": tokens_out,
        "cost": round(cost, 6),
        "flags": flags,
        "duration_s": round(duration, 1),
        "max_gap_s": round(max_gap, 1),
        "first_ts": first_ts,
        "last_ts": last_ts,
    }


def format_summary(data: dict[str, Any]) -> str:
    lines = [
        "# Trace Summary",
        f"Path: {data.get('path') or '-'}",
        f"Events: {data['events']}  Sessions: {len(data['sessions'])}  Turns: {data['turns']}",
        f"Tool calls: {data['tool_calls']}  Errors: {data['tool_errors']}  Duplicate calls: {data['duplicate_calls']} ({data['duplicate_rate']*100:.1f}%)",
        f"Tokens: input={data['tokens_input']} output={data['tokens_output']}  Cost={data['cost']}",
        f"Duration: {data['duration_s']}s  Max gap: {data['max_gap_s']}s",
        f"Models: {', '.join(f'{k}×{v}' for k, v in data['models'].items()) or '-'}",
        "",
        "## Tools",
    ]
    if data["tool_counts"]:
        for name, count in sorted(data["tool_counts"].items(), key=lambda kv: (-kv[1], kv[0])):
            errors = data["tool_error_by_name"].get(name, 0)
            lines.append(f"- {name}: {count} call(s), {errors} error(s)")
    else:
        lines.append("- (none)")
    if data["top_duplicates"]:
        lines.extend(["", "## Repeated calls"])
        for item in data["top_duplicates"]:
            lines.append(f"- ×{item['count']}: {_clip(item['call'], 160)}")
    if data["flags"]:
        lines.extend(["", "## Flag candidates"])
        for value, meta in data["flags"].items():
            lines.append(f"- `{_clip(value, 120)}` (seen {meta['count']}x, tool={meta.get('first_tool') or '-'})")
    if data["event_counts"]:
        lines.extend(["", "## Event counts"])
        for name, count in sorted(data["event_counts"].items()):
            lines.append(f"- {name}: {count}")
    return "\n".join(lines)


def cmd_summary(args: argparse.Namespace, path: Path) -> int:
    if not path.exists():
        print(f"trace: file not found: {path}", file=sys.stderr)
        return 2
    events, bad = load_events(path)
    data = summarize(events)
    data["path"] = str(path)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(format_summary(data))
        if bad:
            print(f"\nWarnings: {len(bad)} malformed line(s)", file=sys.stderr)
    return 0


def cmd_tail(args: argparse.Namespace, path: Path) -> int:
    if not path.exists():
        print(f"trace: file not found: {path}", file=sys.stderr)
        return 2
    events, bad = load_events(path)
    for item in events[-max(1, args.n):]:
        event = item.get("event", "?")
        ts = str(item.get("ts", ""))[11:19]
        if event == "tool_call":
            print(f"{ts} tool_call {item.get('tool')} {_clip(item.get('args_preview'), 160)}")
        elif event == "tool_result":
            status = "ERROR" if item.get("is_error") else "ok"
            print(f"{ts} tool_result {item.get('tool')} {status} {item.get('result_chars')} chars {item.get('duration_ms')}ms")
        elif event == "turn_end":
            usage = item.get("usage") if isinstance(item.get("usage"), dict) else {}
            print(f"{ts} turn_end #{item.get('turn')} in={usage.get('input')} out={usage.get('output')}")
        elif event == "flag_candidate":
            print(f"{ts} FLAG {_clip(item.get('value'), 120)}")
        else:
            print(f"{ts} {event} {_clip(json.dumps(item, ensure_ascii=False), 200)}")
    if bad:
        print(f"Warnings: {len(bad)} malformed line(s)", file=sys.stderr)
    return 0


def cmd_check(args: argparse.Namespace, path: Path) -> int:
    if not path.exists():
        print(f"trace: file not found: {path}", file=sys.stderr)
        return 2
    events, bad = load_events(path)
    data = summarize(events)
    warnings: list[str] = []
    if bad:
        warnings.append(f"{len(bad)} malformed line(s)")
    if data["events"] == 0:
        warnings.append("no events")
    if data["tool_calls"] == 0:
        warnings.append("no tool calls")
    if data["tool_errors"] and data["tool_calls"] and data["tool_errors"] / data["tool_calls"] > 0.3:
        warnings.append(f"tool error rate {data['tool_errors']}/{data['tool_calls']} > 30%")
    if data["duplicate_rate"] > 0.3:
        warnings.append(f"duplicate call rate {data['duplicate_rate']*100:.1f}% > 30%")
    if data["max_gap_s"] > args.stall:
        warnings.append(f"max gap {data['max_gap_s']}s > {args.stall}s")
    if not data["flags"]:
        warnings.append("no flag candidate seen")
    if warnings:
        print("\n".join(f"- {warning}" for warning in warnings))
    else:
        print("OK: trace looks healthy")
    return 1 if (args.strict and warnings) else 0


def cmd_selftest(args: argparse.Namespace) -> int:
    root = Path(tempfile.mkdtemp(prefix="trace-selftest-"))
    try:
        path = root / "trace.jsonl"
        t0 = "2026-01-01T00:00:00+00:00"
        t1 = "2026-01-01T00:01:00+00:00"
        rows = [
            {"ts": t0, "event": "session_start", "session": "s1", "model": "x/y"},
            {"ts": t0, "event": "tool_call", "tool": "bash", "call_id": "1", "args_hash": "a", "args_preview": "nmap -sV target"},
            {"ts": t0, "event": "tool_result", "tool": "bash", "call_id": "1", "duration_ms": 10, "result_chars": 100, "is_error": False},
            {"ts": t1, "event": "tool_call", "tool": "bash", "call_id": "2", "args_hash": "a", "args_preview": "nmap -sV target"},
            {"ts": t1, "event": "tool_result", "tool": "bash", "call_id": "2", "duration_ms": 11, "result_chars": 100, "is_error": False},
            {"ts": t1, "event": "turn_end", "turn": 1, "usage": {"input": 10, "output": 2, "cost": 0.001}},
            {"ts": t1, "event": "flag_candidate", "value": "flag{feedface}", "tool": "bash", "call_id": "2"},
        ]
        path.write_text("\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n", encoding="utf-8")
        data = summarize(load_events(path)[0])
        assert data["tool_calls"] == 2
        assert data["duplicate_calls"] == 1
        assert data["turns"] == 1
        assert data["flags"]["flag{feedface}"]["count"] == 1
        assert data["cost"] == 0.001
        text = format_summary(data)
        assert "Trace Summary" in text and "Repeated calls" in text
        print("PASS: trace selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Inspect trace.jsonl written by the Pi trace extension")
    p.add_argument("--file", help="trace.jsonl path (default: PI_TRACE_FILE / TEAM_BOX_DIR / teams/<code>)")
    sub = p.add_subparsers(dest="command", required=True)
    summary = sub.add_parser("summary")
    summary.add_argument("--json", action="store_true")
    tail = sub.add_parser("tail")
    tail.add_argument("-n", type=int, default=20)
    check = sub.add_parser("check")
    check.add_argument("--strict", action="store_true")
    check.add_argument("--stall", type=float, default=DEFAULT_STALL_SECONDS)
    sub.add_parser("selftest")
    return p


def main(argv: list[str] | None = None) -> int:
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        if args.command == "selftest":
            return cmd_selftest(args)
        path = resolve_trace_path(args.file)
        if path is None:
            print("trace: no trace file; set PI_TRACE_FILE or use --file", file=sys.stderr)
            return 2
        if args.command == "summary":
            return cmd_summary(args, path)
        if args.command == "tail":
            return cmd_tail(args, path)
        if args.command == "check":
            return cmd_check(args, path)
    except BrokenPipeError:
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
