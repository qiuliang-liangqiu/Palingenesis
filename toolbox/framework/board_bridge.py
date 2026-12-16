"""Bridge between the JSON board extension and the legacy framework notes.

The board extension stores per-box state in ``<work>/teams/<code>/.pi-board/board.json``
(or ``<agent>/teams/<code>/.pi-board/board.json`` when ``TBENCH_WORK_DIR`` is not set).
Old TSecBench flows use markdown files ``work/bb_<code>.md`` / ``work/<code>/FINDINGS.md``.
This module lets close-gate and CASELIB archive both sources without double bookkeeping.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")
_FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,24}\{[^{}\n]{4,200}\}")


def safe_code(code: str) -> str:
    return _SAFE.sub("_", str(code)).strip("_") or "unknown"


def _candidate_roots(workdir: Path | None = None) -> list[Path]:
    roots: list[Path] = []
    for env_name in ("TBENCH_WORK_DIR", "PI_WORK_DIR", "PI_CODING_AGENT_DIR"):
        val = (os.environ.get(env_name) or "").strip()
        if val:
            roots.append(Path(val).expanduser())
    roots.append(Path.home() / ".pi" / "agent")
    if workdir is not None:
        roots.append(Path(workdir).expanduser())
    roots.append(ROOT / "work")
    # stable de-dup
    out, seen = [], set()
    for r in roots:
        try:
            key = str(r.resolve())
        except OSError:
            key = str(r)
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def board_paths(code: str, workdir: Path | None = None) -> list[Path]:
    """Return existing per-box board.json candidates for `code`, best first."""
    sc = safe_code(code)
    raw_code = str(code)
    cands: list[Path] = []

    def add(p: Path) -> None:
        try:
            p = Path(p).expanduser()
            if p.is_file() and p.stat().st_size > 0:
                if p not in cands:
                    cands.append(p)
        except OSError:
            pass

    # Explicit box dirs (team_pool/worker env)
    for env_name in ("TEAM_BOX_DIR", "PI_BOX_DIR"):
        val = (os.environ.get(env_name) or "").strip()
        if val:
            add(Path(val) / ".pi-board" / "board.json")
            add(Path(val) / "board.json")

    for root in _candidate_roots(workdir):
        add(root / "teams" / raw_code / ".pi-board" / "board.json")
        if sc != raw_code:
            add(root / "teams" / sc / ".pi-board" / "board.json")
        add(root / raw_code / ".pi-board" / "board.json")

    bd = (os.environ.get("PI_BOARD_DIR") or "").strip()
    if bd:
        p = Path(bd).expanduser()
        if p.suffix.lower() != ".json":
            p = p / "board.json"
        box_code = (os.environ.get("PI_BOX_CODE") or "").strip()
        if box_code == raw_code or (raw_code and raw_code in str(p)):
            add(p)
    return cands


def load_board(path: Path) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def board_has_content(data: dict) -> bool:
    if not isinstance(data, dict):
        return False
    return bool(data.get("memory") or data.get("ideas") or str(data.get("handoff") or "").strip() or data.get("complete"))


def find_board(code: str, workdir: Path | None = None) -> Path | None:
    for p in board_paths(code, workdir):
        if board_has_content(load_board(p)):
            return p
    return None


def has_board_notes(code: str, workdir: Path | None = None) -> bool:
    return find_board(code, workdir) is not None


def _one_line(text: object, limit: int = 500) -> str:
    return " ".join(str(text or "").split())[:limit]


def board_to_markdown(path: Path, code: str) -> str:
    """Render a board.json into sectioned markdown understood by caselib."""
    data = load_board(path)
    mem = data.get("memory") or []
    ideas = data.get("ideas") or []
    complete = data.get("complete")
    family = _one_line(data.get("family"), 120)
    intel = []
    if family:
        intel.append(f"- family: {family}")
    for m in mem:
        if not isinstance(m, dict):
            continue
        kind = _one_line(m.get("kind") or "fact", 20)
        title = _one_line(m.get("title") or m.get("summary"), 120)
        summary = _one_line(m.get("summary") or m.get("content"), 600)
        ev = _one_line(m.get("evidence"), 700)
        line = f"- [{kind}] {m.get('id', '')} {title}: {summary}".strip()
        if ev:
            line += f" | evidence: {ev}"
        refs = m.get("refs") or []
        if refs:
            line += " | refs: " + ",".join(str(x) for x in refs[:8])
        intel.append(line)

    tried = []
    for i in ideas:
        if not isinstance(i, dict):
            continue
        status = _one_line(i.get("status") or "pending", 20)
        content = _one_line(i.get("content"), 500)
        result = _one_line(i.get("result"), 700)
        line = f"- [{status}] {i.get('id', '')} {content}".strip()
        if result:
            line += f" => {result}"
        tried.append(line)

    result_lines = []
    if complete:
        result_lines.append("- status: solved")
        if isinstance(complete, dict):
            desc = _one_line(complete.get("description"), 600)
            if desc:
                result_lines.append(f"- complete: {desc}")
    else:
        result_lines.append("- status: recorded")
    if data.get("playbook"):
        result_lines.append(f"- playbook: {_one_line(data.get('playbook'), 1200)}")
    handoff = _one_line(data.get("handoff"), 800)
    if handoff:
        result_lines.append(f"- handoff: {handoff}")
    blob = "\n".join(intel + tried + result_lines)
    m = _FLAG_RE.search(blob) or _FLAG_RE.search(_one_line(json.dumps(data, ensure_ascii=False), 8000))
    if m:
        result_lines.insert(0, f"- flag: {m.group(0)}")

    parts = [
        f"# {code} · board record",
        "",
        "## META",
        f"- code: {code}",
        f"- family: {family or 'unclassified'}",
        f"- status: {'solved' if complete else 'recorded'}",
        f"- source: {path}",
        "",
        "## INTEL",
        *(intel or ["- (空)"]),
        "",
        "## TRIED",
        *(tried or ["- (空)"]),
        "",
        "## RESULT",
        *result_lines,
        "",
    ]
    return "\n".join(parts)
