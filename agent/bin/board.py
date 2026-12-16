#!/usr/bin/env python3
"""board.py - tiny durable memory / idea board for Pi agents.

One board per workspace (default: ./.pi-board/board.json).

Design goals:
  - zero dependencies, atomic writes, cross-platform file lock
  - memory <= 12, ideas <= 8 (force merge/delete instead of unbounded growth)
  - facts are durable; ideas are hypotheses with a lifecycle
  - stable ids (m001/i001) and unique-prefix lookup

Examples:
  python board.py init --goal "solve the CTF"
  python board.py memory add --kind fact --content "port 80 is nginx" --refs http
  python board.py idea add --content "try SSTI in name parameter" --status pending
  python board.py idea update i001 --status testing --result "payload reflected"
  python board.py context --max-chars 4000
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from fingerprint import build as fingerprint_build, normalize_family
except Exception:  # pragma: no cover - fingerprint is optional
    fingerprint_build = None
    normalize_family = lambda value: str(value or "").strip().lower()

VERSION = 3
MEMORY_CAP = 12
IDEA_CAP = 8
CAND_CAP = 200
CAND_LOG = 200
MERGE_MAX = 8
CONTENT_MAX = 4000
TITLE_MAX = 200
EVIDENCE_MAX = 50000
LOCK_STALE_SECONDS = 15.0

MEMORY_KINDS = ("fact", "evidence", "failure", "hint", "constraint", "note")
IDEA_STATUSES = ("pending", "testing", "verified", "failed", "skipped")

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class BoardError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [x.strip() for x in value.split(",") if x.strip()]
    return [str(x).strip() for x in value if str(x).strip()]


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)] + "…"


def _norm_text(text: str) -> str:
    return " ".join(str(text).lower().split())


def _normalize_id(key: str) -> str:
    """Accept m1 / M001 / i12 as aliases for m001 / i012."""
    m = re.fullmatch(r"([mi])0*(\d+)", key.strip().lower())
    if m:
        return f"{m.group(1)}{int(m.group(2)):03d}"
    return key.strip().lower()


def _find(items: list[dict[str, Any]], id_or_prefix: str) -> dict[str, Any]:
    key = str(id_or_prefix).strip().lower()
    if not key:
        raise BoardError("id is required")
    normalized = _normalize_id(key)
    exact = [x for x in items if str(x.get("id", "")).lower() == normalized]
    if exact:
        return exact[0]
    matches = [x for x in items if str(x.get("id", "")).lower().startswith(normalized)]
    if not matches:
        raise BoardError(f"no entry matching id/prefix: {id_or_prefix}")
    if len(matches) > 1:
        ids = ", ".join(x["id"] for x in matches)
        raise BoardError(f"ambiguous id prefix {id_or_prefix!r}: {ids}")
    return matches[0]


def _next_id(items: list[dict[str, Any]], counter: int, prefix: str) -> tuple[str, int]:
    used = {str(x.get("id", "")) for x in items}
    while True:
        candidate = f"{prefix}{counter:03d}"
        counter += 1
        if candidate not in used:
            return candidate, counter


def resolve_board_path(raw: str | None) -> Path:
    """Accept a board.json path, a board directory, or None (env/default)."""
    if raw:
        p = Path(raw).expanduser()
    else:
        env = os.environ.get("PI_BOARD_DIR", "").strip()
        p = Path(env).expanduser() if env else Path.cwd() / ".pi-board"
    if p.suffix.lower() == ".json" or (p.exists() and p.is_file()):
        return p
    return p / "board.json"


def derive_title(text: str, limit: int = 80) -> str:
    text = " ".join(str(text or "").split())
    if not text:
        return ""
    return text if len(text) <= limit else text[: max(0, limit - 1)] + "…"


def memory_text(item: dict[str, Any]) -> str:
    return str(item.get("summary") or item.get("content") or "")


def empty_board(goal: str = "") -> dict[str, Any]:
    ts = now_iso()
    return {
        "version": VERSION,
        "goal": goal.strip(),
        "complete": None,
        "reason": None,
        "family": "",
        "playbook": "",
        "fingerprint": {},
        "created_at": ts,
        "updated_at": ts,
        "next_memory": 1,
        "next_idea": 1,
        "next_candidate": 1,
        "handoff": "",
        "handoff_at": "",
        "handoff_source": "",
        "handoff_history": [],
        "memory": [],
        "ideas": [],
        "candidates": [],
        "candidate_log": [],
    }


def load_board(path: Path) -> dict[str, Any]:
    if not path.exists():
        return empty_board()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - show a useful message
        raise BoardError(f"cannot read board {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BoardError(f"board {path} is not a JSON object")
    data.setdefault("version", VERSION)
    data.setdefault("goal", "")
    data.setdefault("complete", None)
    data.setdefault("reason", None)
    data.setdefault("family", "")
    data.setdefault("playbook", "")
    data.setdefault("fingerprint", {})
    data.setdefault("created_at", now_iso())
    data.setdefault("updated_at", now_iso())
    data.setdefault("next_memory", len(data.get("memory", [])) + 1)
    data.setdefault("next_idea", len(data.get("ideas", [])) + 1)
    data.setdefault("memory", [])
    data.setdefault("ideas", [])
    data.setdefault("candidates", [])
    data.setdefault("candidate_log", [])
    data.setdefault("next_candidate", len(data.get("candidates", [])) + 1)
    data.setdefault("handoff", "")
    data.setdefault("handoff_at", "")
    data.setdefault("handoff_source", "")
    data.setdefault("handoff_history", [])
    if not isinstance(data["memory"], list) or not isinstance(data["ideas"], list):
        raise BoardError(f"board {path} has invalid memory/ideas arrays")
    # v1 -> v2 migration: flat content becomes summary; title/evidence added.
    for item in data["memory"]:
        if not isinstance(item, dict):
            continue
        summary = str(item.get("summary") if item.get("summary") is not None else item.get("content", ""))
        item["summary"] = summary
        item["content"] = summary
        item["title"] = str(item.get("title") or derive_title(summary))
        item["evidence"] = str(item.get("evidence") or "")
    for item in data["memory"]:
        item.setdefault("supports", [])
    for item in data["ideas"]:
        item.setdefault("from", [])
        item.setdefault("stale", False)
    data["version"] = max(int(data.get("version", VERSION)), VERSION)
    return data


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp_name)


@contextlib.contextmanager
def board_lock(path: Path):
    """Best-effort cross-process lock using an exclusive lock file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.parent / (path.name + ".lock")
    fd: int | None = None
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                age = time.time() - lock.stat().st_mtime
            except FileNotFoundError:
                continue
            if age > LOCK_STALE_SECONDS:
                with contextlib.suppress(FileNotFoundError):
                    lock.unlink()
                continue
            time.sleep(0.02)
    if fd is None:
        raise BoardError(f"board is busy (lock: {lock})")
    try:
        os.write(fd, str(os.getpid()).encode("ascii", "ignore"))
        yield
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(FileNotFoundError):
            lock.unlink()


def save_board(path: Path, data: dict[str, Any]) -> None:
    data["updated_at"] = now_iso()
    _write_json_atomic(path, data)


def _duplicate_memory(board: dict[str, Any], kind: str, content: str, exclude_id: str | None = None) -> dict[str, Any] | None:
    needle = _norm_text(content)
    for item in board["memory"]:
        if exclude_id and item.get("id") == exclude_id:
            continue
        if item.get("kind") == kind and _norm_text(memory_text(item)) == needle:
            return item
    return None


def _duplicate_idea(board: dict[str, Any], content: str, exclude_id: str | None = None) -> dict[str, Any] | None:
    needle = _norm_text(content)
    for item in board["ideas"]:
        if exclude_id and item.get("id") == exclude_id:
            continue
        if _norm_text(item.get("content", "")) == needle:
            return item
    return None


def memory_add(
    board: dict[str, Any],
    kind: str,
    summary: str | None = None,
    refs: Any = None,
    source: str = "cli",
    *,
    title: str | None = None,
    evidence: str = "",
    content: str | None = None,
    upsert: bool = False,
    supports: Any = None,
) -> dict[str, Any]:
    kind = kind.strip().lower()
    if kind not in MEMORY_KINDS:
        raise BoardError(f"invalid kind {kind!r}; expected one of {', '.join(MEMORY_KINDS)}")
    if summary is None:
        summary = content
    summary = str(summary or "").strip()
    if not summary:
        raise BoardError("summary/content is required")
    if len(summary) > CONTENT_MAX:
        raise BoardError(f"summary too long ({len(summary)} > {CONTENT_MAX})")
    title = str(title or derive_title(summary)).strip()
    if len(title) > TITLE_MAX:
        raise BoardError(f"title too long ({len(title)} > {TITLE_MAX})")
    evidence = str(evidence or "").strip()
    if len(evidence) > EVIDENCE_MAX:
        raise BoardError(f"evidence too long ({len(evidence)} > {EVIDENCE_MAX})")
    if upsert:
        for existing in board["memory"]:
            if _norm_text(existing.get("title", "")) == _norm_text(title) or _norm_text(memory_text(existing)) == _norm_text(summary):
                existing.update({
                    "kind": kind,
                    "title": title,
                    "summary": summary,
                    "content": summary,
                    "evidence": evidence,
                    "refs": _as_list(refs),
                    "source": str(source or "cli").strip(),
                    "updated_at": now_iso(),
                })
                return existing
    if len(board["memory"]) >= MEMORY_CAP:
        if not upsert:
            raise BoardError(
                f"memory cap reached ({MEMORY_CAP}); update/merge/delete an existing entry first"
            )
        candidates = [x for x in board["memory"] if x.get("kind") == "note"]
        if not candidates:
            raise BoardError(
                f"memory cap reached ({MEMORY_CAP}); no low-value note to evict; update/merge/delete first"
            )
        victim = min(candidates, key=lambda x: str(x.get("updated_at", "")))
        _invalidate_dependents(board, str(victim.get("id")), "fact evicted by memory cap")
        board["memory"] = [x for x in board["memory"] if x.get("id") != victim.get("id")]
    dup = _duplicate_memory(board, kind, summary)
    if dup:
        raise BoardError(f"duplicate memory already exists: {dup['id']} ({_clip(memory_text(dup), 80)})")
    entry_id, board["next_memory"] = _next_id(board["memory"], int(board.get("next_memory", 1)), "m")
    ts = now_iso()
    entry = {
        "id": entry_id,
        "kind": kind,
        "title": title,
        "summary": summary,
        # v1-compatible alias; new code reads summary.
        "content": summary,
        "evidence": evidence,
        "refs": _as_list(refs),
        "source": str(source or "cli").strip(),
        "created_at": ts,
        "updated_at": ts,
    }
    board["memory"].append(entry)
    for idea_id in _as_list(supports):
        _link_idea(board, idea_id, entry_id)
    return entry


def memory_update(
    board: dict[str, Any],
    entry_id: str,
    kind: str | None = None,
    content: str | None = None,
    refs: Any = None,
    source: str | None = None,
    *,
    title: str | None = None,
    summary: str | None = None,
    evidence: str | None = None,
    # accepted for CLI/tool parity with memory_add; no-op on update
    # (2026-11-28: the CLI passed upsert= but the function did not accept it ->
    #  every memory_update call raised TypeError)
    upsert: bool = False,
    supports: Any = None,
) -> dict[str, Any]:
    entry = _find(board["memory"], entry_id)
    if kind is not None:
        kind = kind.strip().lower()
        if kind not in MEMORY_KINDS:
            raise BoardError(f"invalid kind {kind!r}")
        entry["kind"] = kind
    if summary is None:
        summary = content
    if summary is not None:
        summary = str(summary).strip()
        if not summary:
            raise BoardError("summary/content cannot be empty")
        if len(summary) > CONTENT_MAX:
            raise BoardError(f"summary too long ({len(summary)} > {CONTENT_MAX})")
        dup = _duplicate_memory(board, entry["kind"], summary, exclude_id=entry["id"])
        if dup:
            raise BoardError(f"duplicate memory already exists: {dup['id']}")
        entry["summary"] = summary
        entry["content"] = summary
    if title is not None:
        title = str(title).strip()
        if not title:
            raise BoardError("title cannot be empty")
        if len(title) > TITLE_MAX:
            raise BoardError(f"title too long ({len(title)} > {TITLE_MAX})")
        entry["title"] = title
    if evidence is not None:
        evidence = str(evidence).strip()
        if len(evidence) > EVIDENCE_MAX:
            raise BoardError(f"evidence too long ({len(evidence)} > {EVIDENCE_MAX})")
        entry["evidence"] = evidence
    if refs is not None:
        entry["refs"] = _as_list(refs)
    if source is not None:
        entry["source"] = str(source).strip()
    if supports is not None:
        _unlink_memory(board, entry["id"])
        for idea_id in _as_list(supports):
            _link_idea(board, idea_id, entry["id"])
    entry.setdefault("title", derive_title(memory_text(entry)))
    entry.setdefault("summary", memory_text(entry))
    entry.setdefault("evidence", "")
    entry["updated_at"] = now_iso()
    return entry


def memory_delete(board: dict[str, Any], entry_id: str) -> dict[str, Any]:
    entry = _find(board["memory"], entry_id)
    board["memory"] = [x for x in board["memory"] if x.get("id") != entry["id"]]
    entry["invalidated_ideas"] = _invalidate_dependents(board, entry["id"], "fact deleted")
    return entry


def _invalidate_dependents(board: dict[str, Any], memory_id: str, reason: str) -> list[str]:
    """Detach a memory from every idea that used it and mark those ideas stale."""
    hits: list[str] = []
    for idea in board.get("ideas", []):
        src_ids = idea.get("from") or []
        if memory_id in src_ids:
            idea["from"] = [x for x in src_ids if x != memory_id]
            idea["stale"] = True
            idea["stale_at"] = now_iso()
            idea["stale_reason"] = reason
            hits.append(str(idea.get("id")))
    return hits


def _link_idea(board: dict[str, Any], idea_id: str, memory_id: str) -> bool:
    for idea in board.get("ideas", []):
        if idea.get("id") == idea_id:
            src_ids = idea.setdefault("from", [])
            if memory_id not in src_ids:
                src_ids.append(memory_id)
            return True
    return False


def _unlink_memory(board: dict[str, Any], memory_id: str) -> None:
    for idea in board.get("ideas", []):
        if memory_id in (idea.get("from") or []):
            idea["from"] = [x for x in idea["from"] if x != memory_id]


def idea_add(
    board: dict[str, Any],
    content: str,
    status: str = "pending",
    result: str = "",
    refs: Any = None,
    *,
    upsert: bool = False,
    from_: Any = None,
) -> dict[str, Any]:
    content = str(content).strip()
    if not content:
        raise BoardError("content is required")
    if len(content) > CONTENT_MAX:
        raise BoardError(f"content too long ({len(content)} > {CONTENT_MAX})")
    status = (status or "pending").strip().lower()
    if status not in IDEA_STATUSES:
        raise BoardError(f"invalid status {status!r}; expected one of {', '.join(IDEA_STATUSES)}")
    if upsert:
        needle = _norm_text(content)
        for existing in board["ideas"]:
            if _norm_text(existing.get("content", "")) == needle:
                existing["status"] = status
                existing["result"] = str(result or "").strip()
                existing["refs"] = _as_list(refs)
                existing["updated_at"] = now_iso()
                return existing
    if len(board["ideas"]) >= IDEA_CAP:
        if not upsert:
            raise BoardError(f"idea cap reached ({IDEA_CAP}); update/delete/merge an existing idea first")
        candidates = [x for x in board["ideas"] if x.get("status") in ("skipped", "failed")]
        if not candidates:
            raise BoardError(f"idea cap reached ({IDEA_CAP}); no skipped/failed idea to evict; update/delete first")
        victim = min(candidates, key=lambda x: str(x.get("updated_at", "")))
        board["ideas"] = [x for x in board["ideas"] if x.get("id") != victim.get("id")]
    dup = _duplicate_idea(board, content)
    if dup:
        raise BoardError(f"duplicate idea already exists: {dup['id']} ({_clip(dup['content'], 80)})")
    ts = now_iso()
    idea_id, board["next_idea"] = _next_id(board["ideas"], int(board.get("next_idea", 1)), "i")
    known = {str(x.get("id")) for x in board.get("memory", [])}
    edges = [x for x in _as_list(from_) if x in known]
    entry = {
        "id": idea_id,
        "content": content,
        "status": status,
        "result": str(result or "").strip(),
        "refs": _as_list(refs),
        "from": edges,
        "stale": False,
        "created_at": ts,
        "updated_at": ts,
    }
    board["ideas"].append(entry)
    return entry


def idea_update(
    board: dict[str, Any],
    idea_id: str,
    status: str | None = None,
    result: str | None = None,
    refs: Any = None,
    from_: Any = None,
) -> dict[str, Any]:
    entry = _find(board["ideas"], idea_id)
    if status is not None:
        status = status.strip().lower()
        if status not in IDEA_STATUSES:
            raise BoardError(f"invalid status {status!r}")
        entry["status"] = status
    if result is not None:
        entry["result"] = str(result).strip()
    if refs is not None:
        entry["refs"] = _as_list(refs)
    if from_ is not None:
        known = {str(x.get("id")) for x in board.get("memory", [])}
        entry["from"] = [x for x in _as_list(from_) if x in known]
    if entry["status"] in ("verified", "failed") and not entry.get("result"):
        raise BoardError(f"idea {entry['id']} -> {entry['status']} requires a result/evidence summary")
    if entry.get("stale") and entry.get("status") in ("verified", "failed"):
        entry["stale"] = False
        entry["stale_cleared_at"] = now_iso()
    entry["updated_at"] = now_iso()
    return entry


def idea_delete(board: dict[str, Any], idea_id: str) -> dict[str, Any]:
    entry = _find(board["ideas"], idea_id)
    board["ideas"] = [x for x in board["ideas"] if x.get("id") != entry["id"]]
    return entry


def candidate_add(
    board: dict[str, Any],
    kind: str,
    payload: dict[str, Any],
    worker: str = "",
    source: str = "agent",
) -> dict[str, Any]:
    """Queue a proposed memory/idea. Does not touch the board semantics."""
    kind = str(kind).strip().lower()
    if kind not in ("memory", "idea"):
        raise BoardError(f"invalid candidate kind {kind!r}; expected memory|idea")
    if kind == "memory":
        mk = str(payload.get("kind") or "").strip().lower()
        if mk not in MEMORY_KINDS:
            raise BoardError(f"invalid memory kind {mk!r}")
        summary = str(payload.get("summary") or payload.get("content") or "").strip()
        if not summary:
            raise BoardError("candidate memory requires summary/content")
        if len(summary) > CONTENT_MAX:
            raise BoardError("candidate summary too long")
        payload = {
            "kind": mk,
            "title": str(payload.get("title") or "").strip(),
            "summary": summary,
            "evidence": str(payload.get("evidence") or "").strip(),
            "refs": _as_list(payload.get("refs")),
            "supports": _as_list(payload.get("supports")),
        }
    else:
        content = str(payload.get("content") or "").strip()
        if not content:
            raise BoardError("candidate idea requires content")
        if len(content) > CONTENT_MAX:
            raise BoardError("candidate content too long")
        status = str(payload.get("status") or "pending").strip().lower()
        if status not in IDEA_STATUSES:
            raise BoardError(f"invalid idea status {status!r}")
        payload = {
            "content": content,
            "status": status,
            "result": str(payload.get("result") or "").strip(),
            "refs": _as_list(payload.get("refs")),
            "from": _as_list(payload.get("from")),
        }
    cands = board.setdefault("candidates", [])
    dropped = None
    if len(cands) >= CAND_CAP:
        pending = [x for x in cands if x.get("status") == "pending"]
        if pending:
            victim = pending[0]
            victim["status"] = "rejected"
            victim["reason"] = "candidate queue overflow"
            victim["decided_at"] = now_iso()
            dropped = victim.get("id")
    entry_id, board["next_candidate"] = _next_id(cands, int(board.get("next_candidate", 1)), "c")
    entry = {
        "id": entry_id,
        "kind": kind,
        "payload": payload,
        "worker": str(worker or "").strip(),
        "source": str(source or "agent").strip(),
        "status": "pending",
        "proposed_at": now_iso(),
        "decided_at": None,
        "reason": "",
    }
    cands.append(entry)
    if len(cands) > CAND_CAP:
        overflow = len(cands) - CAND_CAP
        kept: list[dict[str, Any]] = []
        for c in cands:
            if overflow > 0 and c.get("status") != "pending":
                overflow -= 1
                continue
            kept.append(c)
        board["candidates"] = kept
    board.setdefault("candidate_log", [])
    board["candidate_log"].append({"id": entry_id, "status": "queued", "reason": "", "at": entry["proposed_at"]})
    if len(board["candidate_log"]) > CAND_LOG:
        board["candidate_log"] = board["candidate_log"][-CAND_LOG:]
    return entry


def _candidate_merge_memory(board: dict[str, Any], payload: dict[str, Any]) -> tuple[str, str]:
    kind = payload["kind"]
    summary = payload["summary"]
    dup = _duplicate_memory(board, kind, summary)
    if dup:
        if payload.get("evidence") and len(payload["evidence"]) > len(dup.get("evidence", "")):
            dup["evidence"] = payload["evidence"]
        dup["refs"] = sorted({*(dup.get("refs") or []), *(payload.get("refs") or [])})
        for idea_id in payload.get("supports") or []:
            _link_idea(board, idea_id, dup["id"])
        dup["updated_at"] = now_iso()
        return "merged", dup["id"]
    if kind == "fact":
        title = _norm_text(payload.get("title") or summary)
        conflicts = [m for m in board.get("memory", []) if m.get("kind") == "fact"
                     and _norm_text(m.get("title") or memory_text(m)) == title
                     and _norm_text(memory_text(m)) != _norm_text(summary)]
        if conflicts:
            entry = memory_add(
                board, kind,
                summary=summary,
                title=payload.get("title") or None,
                evidence=payload.get("evidence", ""),
                refs=payload.get("refs"),
                source="candidate",
                supports=payload.get("supports"),
            )
            entry["conflict"] = True
            entry["conflict_with"] = [m["id"] for m in conflicts]
            for m in conflicts:
                m["conflict"] = True
                m["conflict_with"] = sorted({*(m.get("conflict_with") or []), entry["id"]})
            return "conflict", entry["id"]
    entry = memory_add(
        board, kind,
        summary=summary,
        title=payload.get("title") or None,
        evidence=payload.get("evidence", ""),
        refs=payload.get("refs"),
        source="candidate",
        upsert=True,
        supports=payload.get("supports"),
    )
    return "applied", entry["id"]


def _candidate_merge_idea(board: dict[str, Any], payload: dict[str, Any]) -> tuple[str, str]:
    dup = _duplicate_idea(board, payload["content"])
    if dup:
        if payload.get("result"):
            dup["result"] = payload["result"]
        if payload.get("status"):
            dup["status"] = payload["status"]
        dup["refs"] = sorted({*(dup.get("refs") or []), *(payload.get("refs") or [])})
        known = {str(x.get("id")) for x in board.get("memory", [])}
        dup["from"] = sorted({*(dup.get("from") or []), *[x for x in payload.get("from") or [] if x in known]})
        dup["updated_at"] = now_iso()
        return "merged", dup["id"]
    entry = idea_add(
        board,
        payload["content"],
        status=payload.get("status", "pending"),
        result=payload.get("result", ""),
        refs=payload.get("refs"),
        upsert=True,
        from_=payload.get("from"),
    )
    return "applied", entry["id"]


def candidate_merge(board: dict[str, Any], max_n: int = MERGE_MAX) -> list[dict[str, Any]]:
    """Drain pending candidates (oldest first). Deterministic rules; single writer."""
    results: list[dict[str, Any]] = []
    pending = [c for c in board.get("candidates", []) if c.get("status") == "pending"]
    pending.sort(key=lambda c: str(c.get("proposed_at", "")))
    for cand in pending[: max(1, int(max_n))]:
        try:
            if cand["kind"] == "memory":
                outcome, ref = _candidate_merge_memory(board, cand["payload"])
            else:
                outcome, ref = _candidate_merge_idea(board, cand["payload"])
            cand["status"] = outcome
            cand["ref"] = ref
            cand["reason"] = ""
        except BoardError as exc:
            cand["status"] = "rejected"
            cand["reason"] = str(exc)
        cand["decided_at"] = now_iso()
        board.setdefault("candidate_log", []).append(
            {"id": cand["id"], "status": cand["status"], "reason": cand.get("reason", ""), "at": cand["decided_at"]}
        )
        results.append({"id": cand["id"], "status": cand["status"], "ref": cand.get("ref", ""), "reason": cand.get("reason", "")})
    board["candidate_log"] = board.get("candidate_log", [])[-CAND_LOG:]
    return results


def candidate_reject(board: dict[str, Any], cand_id: str, reason: str = "") -> dict[str, Any]:
    cand = _find(board.get("candidates", []), cand_id)
    if cand.get("status") != "pending":
        raise BoardError(f"candidate {cand['id']} is already {cand.get('status')}")
    cand["status"] = "rejected"
    cand["reason"] = str(reason or "").strip()
    cand["decided_at"] = now_iso()
    board.setdefault("candidate_log", []).append(
        {"id": cand["id"], "status": "rejected", "reason": cand["reason"], "at": cand["decided_at"]}
    )
    return cand


def _parse_time(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _lease_alive(entry: dict[str, Any]) -> bool:
    heartbeat = _parse_time(entry.get("heartbeat_at"))
    if heartbeat is None:
        return False
    ttl = int(entry.get("ttl") or 900)
    return (datetime.now(timezone.utc) - heartbeat).total_seconds() < ttl


def idea_claim(board: dict[str, Any], idea_id: str, worker: str, ttl: int = 900) -> dict[str, Any]:
    entry = _find(board["ideas"], idea_id)
    worker = str(worker or "").strip()
    if not worker:
        raise BoardError("worker is required")
    if entry.get("status") in ("verified", "failed", "skipped"):
        raise BoardError(f"idea {entry['id']} is already {entry['status']}")
    owner = str(entry.get("worker") or "")
    if owner and owner != worker and _lease_alive(entry):
        raise BoardError(f"idea {entry['id']} is claimed by {owner} until heartbeat+{entry.get('ttl') or 900}s")
    now = now_iso()
    entry["worker"] = worker
    entry["claimed_at"] = entry.get("claimed_at") or now
    entry["heartbeat_at"] = now
    entry["ttl"] = max(30, int(ttl))
    entry["status"] = "testing"
    entry["updated_at"] = now
    return entry


def idea_heartbeat(board: dict[str, Any], idea_id: str, worker: str) -> dict[str, Any]:
    entry = _find(board["ideas"], idea_id)
    worker = str(worker or "").strip()
    if str(entry.get("worker") or "") != worker:
        raise BoardError(f"idea {entry['id']} is not claimed by {worker or '(empty)'}")
    if not _lease_alive(entry):
        raise BoardError(f"idea {entry['id']} lease expired; claim it again")
    entry["heartbeat_at"] = now_iso()
    entry["updated_at"] = entry["heartbeat_at"]
    return entry


def idea_release(board: dict[str, Any], idea_id: str, worker: str) -> dict[str, Any]:
    entry = _find(board["ideas"], idea_id)
    worker = str(worker or "").strip()
    if entry.get("worker") and str(entry["worker"]) != worker:
        raise BoardError(f"idea {entry['id']} is claimed by {entry['worker']}")
    entry["worker"] = ""
    entry["claimed_at"] = ""
    entry["heartbeat_at"] = ""
    if entry.get("status") == "testing":
        entry["status"] = "pending"
    entry["updated_at"] = now_iso()
    return entry


def idea_conclude(
    board: dict[str, Any],
    idea_id: str,
    worker: str,
    status: str,
    result: str,
    to_fact: str = "",
) -> dict[str, Any]:
    entry = _find(board["ideas"], idea_id)
    worker = str(worker or "").strip()
    if entry.get("worker") and str(entry["worker"]) != worker:
        raise BoardError(f"idea {entry['id']} is claimed by {entry['worker']}")
    status = status.strip().lower()
    if status not in ("verified", "failed", "skipped"):
        raise BoardError("conclude status must be verified/failed/skipped")
    result = str(result or "").strip()
    if not result:
        raise BoardError("conclude requires a result/evidence summary")
    entry["status"] = status
    entry["result"] = result
    entry["to_fact"] = str(to_fact or "").strip()
    entry["worker"] = ""
    entry["claimed_at"] = ""
    entry["heartbeat_at"] = ""
    entry["updated_at"] = now_iso()
    return entry


def idea_expire(board: dict[str, Any]) -> list[str]:
    expired: list[str] = []
    for entry in board.get("ideas", []):
        if entry.get("worker") and not _lease_alive(entry):
            expired.append(str(entry.get("id")))
            entry["worker"] = ""
            entry["claimed_at"] = ""
            entry["heartbeat_at"] = ""
            if entry.get("status") == "testing":
                entry["status"] = "pending"
            entry["updated_at"] = now_iso()
    return expired


def board_complete(board: dict[str, Any], description: str, from_ids: Any = None, force: bool = False) -> dict[str, Any]:
    description = str(description or "").strip()
    if not description:
        raise BoardError("complete description is required")
    ids = _as_list(from_ids)
    if not ids and not force:
        raise BoardError("complete requires --from <verified idea/evidence> or --force")
    verified = False
    for ref in ids:
        idea = next((x for x in board.get("ideas", []) if str(x.get("id")) == ref), None)
        mem = next((x for x in board.get("memory", []) if str(x.get("id")) == ref), None)
        if idea is None and mem is None:
            raise BoardError(f"complete --from references missing id: {ref}")
        if idea and idea.get("status") == "verified":
            verified = True
        if mem and mem.get("kind") == "evidence":
            verified = True
    if ids and not verified and not force:
        raise BoardError("complete --from has no verified idea or evidence memory; use --force if intentional")
    board["complete"] = {
        "from": ids,
        "description": description,
        "at": now_iso(),
        "forced": bool(force and not verified),
    }
    return board["complete"]


def _reason_live(value: dict[str, Any] | None) -> bool:
    if not isinstance(value, dict) or not value.get("worker"):
        return False
    heartbeat = _parse_time(value.get("heartbeat_at"))
    if heartbeat is None:
        return False
    ttl = int(value.get("ttl") or 300)
    return (datetime.now(timezone.utc) - heartbeat).total_seconds() < ttl


def reason_claim(board: dict[str, Any], worker: str, ttl: int = 300) -> dict[str, Any]:
    worker = str(worker or "").strip()
    if not worker:
        raise BoardError("worker is required")
    current = board.get("reason")
    if isinstance(current, dict) and current.get("worker") and current.get("worker") != worker and _reason_live(current):
        raise BoardError(f"reason is claimed by {current['worker']} until heartbeat+{current.get('ttl') or 300}s")
    now = now_iso()
    board["reason"] = {
        "worker": worker,
        "claimed_at": current.get("claimed_at") if isinstance(current, dict) and current.get("worker") == worker else now,
        "heartbeat_at": now,
        "ttl": max(30, int(ttl)),
    }
    return board["reason"]


def reason_heartbeat(board: dict[str, Any], worker: str) -> dict[str, Any]:
    current = board.get("reason")
    if not isinstance(current, dict) or current.get("worker") != str(worker or "").strip():
        raise BoardError(f"reason is not claimed by {worker or '(empty)'}")
    if not _reason_live(current):
        raise BoardError("reason lease expired; claim again")
    current["heartbeat_at"] = now_iso()
    return current


def reason_release(board: dict[str, Any], worker: str) -> dict[str, Any] | None:
    current = board.get("reason")
    if not isinstance(current, dict):
        return None
    if current.get("worker") and current["worker"] != str(worker or "").strip():
        raise BoardError(f"reason is claimed by {current['worker']}")
    board["reason"] = None
    return current


def reason_expire(board: dict[str, Any]) -> bool:
    current = board.get("reason")
    if isinstance(current, dict) and current.get("worker") and not _reason_live(current):
        board["reason"] = None
        return True
    return False


def board_text(board: dict[str, Any]) -> str:
    parts = [str(board.get("goal") or ""), str(board.get("family") or ""), str(board.get("playbook") or "")]
    for item in board.get("memory", []):
        parts.extend(str(item.get(k) or "") for k in ("title", "summary", "evidence"))
    for item in board.get("ideas", []):
        parts.extend(str(item.get(k) or "") for k in ("content", "result"))
    return "\n".join(parts)


def board_fingerprint(board: dict[str, Any]) -> dict[str, Any]:
    fp = board.get("fingerprint")
    if isinstance(fp, dict) and fp.get("hash"):
        return fp
    if fingerprint_build is None:
        return {}
    fp = fingerprint_build(board_text(board), family=board.get("family") or None)
    return fp


def board_warnings(board: dict[str, Any]) -> list[str]:
    warnings: list[str] = []
    mem = board.get("memory", [])
    ideas = board.get("ideas", [])
    if len(mem) > MEMORY_CAP:
        warnings.append(f"memory over cap: {len(mem)}/{MEMORY_CAP}")
    if len(ideas) > IDEA_CAP:
        warnings.append(f"ideas over cap: {len(ideas)}/{IDEA_CAP}")
    if isinstance(board.get("reason"), dict) and board["reason"].get("worker") and not _reason_live(board["reason"]):
        warnings.append(f"reason lease expired (worker {board['reason'].get('worker')})")
    seen_mem: dict[tuple[str, str], str] = {}
    for item in mem:
        key = (item.get("kind", ""), _norm_text(memory_text(item)))
        if key in seen_mem:
            warnings.append(f"duplicate memory: {seen_mem[key]} / {item.get('id')}")
        else:
            seen_mem[key] = item.get("id", "?")
    seen_idea: dict[str, str] = {}
    for item in ideas:
        key = _norm_text(item.get("content", ""))
        if key in seen_idea:
            warnings.append(f"duplicate idea: {seen_idea[key]} / {item.get('id')}")
        else:
            seen_idea[key] = item.get("id", "?")
    now = datetime.now(timezone.utc)
    for item in ideas:
        if item.get("worker") and not _lease_alive(item):
            warnings.append(f"idea {item.get('id')} lease expired (worker {item.get('worker')})")
        if item.get("status") != "testing":
            continue
        try:
            stamp = datetime.fromisoformat(str(item.get("updated_at", "")))
        except ValueError:
            continue
        minutes = (now - stamp).total_seconds() / 60
        if minutes > 45:
            warnings.append(f"idea {item.get('id')} testing for {minutes:.0f} min; update or close it")
    return warnings


def format_memory_table(
    items: list[dict[str, Any]],
    max_chars: int = 120,
    support_map: dict[str, list[str]] | None = None,
) -> str:
    if not items:
        return "No memory entries."
    support_map = support_map or {}
    lines = ["| ID | Kind | Title | Summary | Evidence | Refs | Supports | Updated |", "|---|---|---|---|---|---|---|---|"]
    for item in items:
        refs = ", ".join(item.get("refs", [])) or "-"
        evidence = item.get("evidence", "")
        ev = f"{len(evidence)}c" if evidence else "-"
        supports = ", ".join(support_map.get(str(item.get("id")), [])) or "-"
        lines.append(
            "| {id} | {kind} | {title} | {summary} | {ev} | {refs} | {sup} | {updated} |".format(
                id=item.get("id", "?"),
                kind=item.get("kind", "?"),
                title=_clip(item.get("title") or derive_title(memory_text(item)), 60).replace("|", "\\|"),
                summary=_clip(memory_text(item), max_chars).replace("|", "\\|"),
                ev=ev,
                refs=_clip(refs, 50).replace("|", "\\|"),
                sup=_clip(supports, 40).replace("|", "\\|"),
                updated=str(item.get("updated_at", ""))[:19],
            )
        )
    return "\n".join(lines)


def format_idea_table(items: list[dict[str, Any]], max_chars: int = 100) -> str:
    if not items:
        return "No ideas."
    lines = ["| ID | Status | From | Owner | Idea | Result | Updated |", "|---|---|---|---|---|---|---|"]
    for item in items:
        lines.append(
            "| {id} | {status} | {src} | {owner} | {content} | {result} | {updated} |".format(
                id=item.get("id", "?"),
                status=("{status} STALE".format(status=item.get("status", "?")) if item.get("stale") else item.get("status", "?")),
                src=_clip(", ".join(item.get("from") or []) or "-", 30),
                owner=_clip(str(item.get("worker") or "-"), 40),
                content=_clip(item.get("content", ""), max_chars).replace("|", "\\|"),
                result=_clip(item.get("result", "") or "-", max_chars).replace("|", "\\|"),
                updated=str(item.get("updated_at", ""))[:19],
            )
        )
    return "\n".join(lines)


def board_summary(board: dict[str, Any]) -> str:
    mem = board.get("memory", [])
    ideas = board.get("ideas", [])
    parts = [
        "# Board",
        f"Goal: {board.get('goal') or '-'}",
        f"Family: {board.get('family') or '-'}",
        f"Handoff: {_clip(str(board.get('handoff') or '-'), 700)}",
        f"Complete: {_clip(str((board.get('complete') or {}).get('description') or '-'), 240)}",
        f"Memory: {len(mem)}/{MEMORY_CAP}  |  Ideas: {len(ideas)}/{IDEA_CAP}",
        "",
        "## Playbook",
        _clip(str(board.get("playbook") or "-"), 2000),
        "",
        "## Memory (durable facts/evidence/failures/hints/constraints)",
        format_memory_table(
            mem,
            support_map={str(m.get("id")): [str(i.get("id")) for i in ideas if str(m.get("id")) in (i.get("from") or [])]
                        for m in mem},
        ),
        "",
        "## Ideas (hypotheses, not facts)",
        format_idea_table(ideas),
    ]
    pending = [c for c in board.get("candidates", []) if c.get("status") == "pending"]
    if pending:
        parts.extend(["", f"## Candidates pending ({len(pending)})", *[f"- {c.get('id')} [{c.get('kind')}] {_clip(str((c.get('payload') or {}).get('summary') or (c.get('payload') or {}).get('content') or ''), 100)}" for c in pending[:5]]])
    warnings = board_warnings(board)
    if warnings:
        parts.extend(["", "## Warnings", *[f"- {w}" for w in warnings]])
    return "\n".join(parts)


def board_context(board: dict[str, Any], max_chars: int = 5000) -> str:
    mem = board.get("memory", [])
    ideas = board.get("ideas", [])
    if not mem and not ideas and not board.get("goal") and not board.get("family") and not board.get("playbook"):
        return ""
    parts = ["## Board Snapshot", f"Goal: {board.get('goal') or '-'}"]
    if board.get("family"):
        parts.append(f"Family: {board.get('family')}")
    if board.get("handoff"):
        parts.append("Handoff: " + _clip(str(board.get("handoff")), 700))
    if board.get("complete"):
        parts.append(f"Complete: {_clip(str(board['complete'].get('description') or ''), 300)}")
    if board.get("playbook"):
        parts.append(f"Playbook: {_clip(str(board.get('playbook')), 700)}")
    parts.append(f"Memory {len(mem)}/{MEMORY_CAP}:")
    if mem:
        for item in mem:
            refs = f" (refs: {', '.join(item.get('refs', []))})" if item.get("refs") else ""
            ev = f" (evidence: {len(item.get('evidence', ''))} chars)" if item.get("evidence") else ""
            parts.append(
                f"- [{item.get('kind')}] {item.get('id')}: {_clip(item.get('title') or derive_title(memory_text(item)), 80)}"
                f" — {_clip(memory_text(item), 180)}{ev}{refs}"
            )
    else:
        parts.append("- (empty)")
    parts.append(f"Ideas {len(ideas)}/{IDEA_CAP}:")
    if ideas:
        for item in ideas:
            result = f" -> {_clip(item.get('result', ''), 160)}" if item.get("result") else ""
            owner = f" @{item.get('worker')}" if item.get("worker") else ""
            to_fact = f" -> fact {item.get('to_fact')}" if item.get("to_fact") else ""
            src = f" <- {",".join(item.get('from') or [])}" if item.get("from") else ""
            stale = " !STALE" if item.get("stale") else ""
            parts.append(f"- [{item.get('status')}{stale}]{src}{owner} {item.get('id')}: {_clip(item.get('content', ''), 180)}{result}{to_fact}")
    else:
        parts.append("- (empty)")
    pending = [c for c in board.get("candidates", []) if c.get("status") == "pending"]
    if pending:
        parts.append(f"Candidates pending: {len(pending)} (run 'candidate merge')")
    warnings = board_warnings(board)
    if warnings:
        parts.append("Warnings: " + " | ".join(warnings[:4]))
    text = "\n".join(parts)
    if len(text) <= max_chars:
        return text
    return text[: max(0, max_chars - 1)] + "…"


def print_json(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def emit(text: str) -> None:
    print(text)


def cmd_init(args: argparse.Namespace, path: Path) -> int:
    with board_lock(path):
        board = load_board(path)
        if args.goal is not None:
            board["goal"] = args.goal.strip()
        if getattr(args, "family", None) is not None:
            board["family"] = normalize_family(args.family)
        if getattr(args, "playbook", None) is not None:
            board["playbook"] = args.playbook.strip()
        board.setdefault("version", VERSION)
        save_board(path, board)
    if args.json:
        print_json(board)
    else:
        emit(f"board: {path}")
        emit(f"goal: {board.get('goal') or '-'}")
    return 0


def cmd_goal(args: argparse.Namespace, path: Path) -> int:
    with board_lock(path):
        board = load_board(path)
        if args.text is not None:
            board["goal"] = args.text.strip()
            save_board(path, board)
        goal = board.get("goal", "")
    if args.json:
        print_json({"goal": goal})
    else:
        emit(goal or "(no goal)")
    return 0


def cmd_summary(args: argparse.Namespace, path: Path) -> int:
    board = load_board(path)
    if args.json:
        print_json(board)
    else:
        emit(board_summary(board))
    return 0


def cmd_context(args: argparse.Namespace, path: Path) -> int:
    board = load_board(path)
    text = board_context(board, max_chars=args.max_chars)
    if args.json:
        print_json({"context": text, "warnings": board_warnings(board)})
    else:
        emit(text or "Board is empty.")
    return 0


def cmd_check(args: argparse.Namespace, path: Path) -> int:
    board = load_board(path)
    warnings = board_warnings(board)
    if args.json:
        print_json({"warnings": warnings, "memory": len(board["memory"]), "ideas": len(board["ideas"])})
    else:
        if not warnings:
            emit("OK: board is within caps and has no duplicate/stale ideas")
        else:
            emit("\n".join(f"- {w}" for w in warnings))
    if args.strict and warnings:
        return 1
    return 0


def cmd_export(args: argparse.Namespace, path: Path) -> int:
    board = load_board(path)
    print_json(board)
    return 0


def _memory_filtered(board: dict[str, Any], kind: str | None) -> list[dict[str, Any]]:
    items = board.get("memory", [])
    if kind:
        items = [x for x in items if x.get("kind") == kind]
    return items


def handoff_set(board: dict[str, Any], text: str, source: str = "agent") -> dict[str, Any]:
    """Store the one-screen handoff for the next worker (bounded, with history)."""
    text = str(text or "").strip()
    if not text:
        raise BoardError("handoff text is required")
    if len(text) > 2000:
        raise BoardError("handoff too long (>2000)")
    prev = str(board.get("handoff") or "")
    if prev and prev != text:
        hist = board.setdefault("handoff_history", [])
        hist.append({"text": prev, "at": board.get("handoff_at", ""), "source": board.get("handoff_source", "")})
        board["handoff_history"] = hist[-3:]
    board["handoff"] = text
    board["handoff_at"] = now_iso()
    board["handoff_source"] = str(source or "agent").strip()
    return {"handoff": text, "at": board["handoff_at"], "source": board["handoff_source"]}


def handoff_auto(board: dict[str, Any]) -> str:
    """Deterministic handoff from board state (no model needed)."""
    goal = str(board.get("goal") or "-").strip()
    fam = str(board.get("family") or "-").strip()
    ideas = board.get("ideas", [])
    mem = board.get("memory", [])
    nxt = [i for i in ideas if i.get("status") in ("pending", "testing")][:4]
    stale = [i for i in ideas if i.get("stale")][:3]
    done = [i for i in ideas if i.get("status") in ("verified", "failed")][-3:]
    facts = [m for m in mem if m.get("kind") in ("fact", "evidence")][-4:]
    fails = [m for m in mem if m.get("kind") == "failure"][:3]
    parts = [f"目标: {goal}", f"Family: {fam}"]
    if nxt:
        parts.append("下一步: " + "; ".join(_clip(str(i.get("content") or ""), 80) for i in nxt))
    if facts:
        parts.append("已确认: " + "; ".join(_clip(memory_text(m), 90) for m in facts))
    if done:
        parts.append("最近结论: " + "; ".join(_clip(str(i.get("result") or i.get("content") or ""), 70) for i in done))
    if fails:
        parts.append("已排除: " + "; ".join(_clip(memory_text(m), 80) for m in fails))
    if stale:
        parts.append("注意 STALE: " + ", ".join(str(i.get("id")) for i in stale))
    pending = [c for c in board.get("candidates", []) if c.get("status") == "pending"]
    if pending:
        parts.append(f"待合并候选: {len(pending)}")
    text = "\n".join(parts)
    return text[:1400]


def cmd_handoff(args: argparse.Namespace, path: Path) -> int:
    action = args.action
    board = load_board(path)
    if action == "show":
        if getattr(args, "raw", False):
            emit(board.get("handoff") or "")
            return 0
        text = board.get("handoff") or handoff_auto(board)
        if args.json:
            print_json({"handoff": text, "at": board.get("handoff_at", ""), "source": board.get("handoff_source", "")})
        else:
            emit(text or "(empty)")
        return 0
    with board_lock(path):
        board = load_board(path)
        if action == "set":
            text = args.text
            if args.file:
                text = Path(args.file).read_text(encoding="utf-8")
            entry = handoff_set(board, text, source=args.source)
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit("handoff updated (%d chars, source=%s)" % (len(entry["handoff"]), entry["source"]))
            return 0
        if action == "auto":
            text = handoff_auto(board)
            entry = handoff_set(board, text, source="auto")
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit("handoff auto (%d chars)" % len(entry["handoff"]))
            return 0
        if action == "clear":
            board["handoff"] = ""
            board["handoff_at"] = now_iso()
            board["handoff_source"] = "clear"
            save_board(path, board)
            emit("handoff cleared")
            return 0
    raise BoardError(f"unknown handoff action: {action}")


def cmd_candidate(args: argparse.Namespace, path: Path) -> int:
    action = args.action
    if action == "list":
        board = load_board(path)
        items = [c for c in board.get("candidates", [])
                 if not getattr(args, "status", None) or c.get("status") == args.status]
        if args.json:
            print_json(items)
        else:
            emit("| ID | Kind | Status | Worker | Payload | Proposed |")
            emit("|---|---|---|---|---|---|")
            for c in items:
                p = c.get("payload", {})
                label = p.get("summary") or p.get("content") or ""
                emit("| {id} | {kind} | {st} | {w} | {p} | {t} |".format(
                    id=c.get("id"), kind=c.get("kind"), st=c.get("status"),
                    w=c.get("worker") or "-", p=_clip(label, 70).replace("|", "\\|"),
                    t=str(c.get("proposed_at", ""))[:19]))
        return 0
    with board_lock(path):
        board = load_board(path)
        if action == "add":
            payload = {
                "kind": getattr(args, "mkind", None),
                "title": getattr(args, "title", None),
                "summary": getattr(args, "summary", None) or getattr(args, "content", None),
                "evidence": getattr(args, "evidence", None),
                "refs": getattr(args, "refs", None),
                "supports": getattr(args, "supports", None),
                "content": getattr(args, "content", None),
                "status": getattr(args, "idea_status", None),
                "result": getattr(args, "result", None),
                "from": getattr(args, "from_", None),
            }
            entry = candidate_add(board, args.kind, payload,
                                  worker=getattr(args, "worker", ""),
                                  source=getattr(args, "source", "agent"))
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"queued candidate {entry['id']} [{entry['kind']}] (pending merge)")
            return 0
        if action == "merge":
            results = candidate_merge(board, getattr(args, "max", MERGE_MAX) or MERGE_MAX)
            save_board(path, board)
            if args.json:
                print_json(results)
            else:
                if not results:
                    emit("no pending candidates")
                for r in results:
                    emit(f"{r['id']} -> {r['status']}{(' ' + r['ref']) if r.get('ref') else ''}{(' (' + r['reason'] + ')') if r.get('reason') else ''}")
            return 0
        if action == "reject":
            entry = candidate_reject(board, args.cand_id, getattr(args, "reason", ""))
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"rejected candidate {entry['id']}")
            return 0
    raise BoardError(f"unknown candidate action: {action}")


def cmd_memory(args: argparse.Namespace, path: Path) -> int:
    action = args.action
    if action == "list":
        board = load_board(path)
        items = _memory_filtered(board, args.kind)
        if args.json:
            print_json(items)
        else:
            emit(format_memory_table(items, max_chars=args.max_chars))
        return 0
    if action == "search":
        board = load_board(path)
        query = args.query if args.query is not None else args.query_pos
        if not query:
            raise BoardError("query is required")
        q = _norm_text(query)
        items = [
            x
            for x in board.get("memory", [])
            if q
            in _norm_text(
                " ".join(
                    [memory_text(x), str(x.get("title", "")), str(x.get("evidence", "")), " ".join(x.get("refs", []))]
                )
            )
        ]
        if args.json:
            print_json(items)
        else:
            emit(format_memory_table(items, max_chars=args.max_chars))
        return 0
    if action == "show":
        board = load_board(path)
        entry = _find(board["memory"], args.entry_id)
        if args.json:
            print_json(entry)
        else:
            emit(f"{entry['id']} [{entry['kind']}] {entry.get('title', '')}")
            emit(f"summary: {memory_text(entry)}")
            if entry.get("evidence"):
                emit("\n## Evidence\n" + str(entry["evidence"]))
            if entry.get("refs"):
                emit("refs: " + ", ".join(entry["refs"]))
            emit(f"source: {entry.get('source', '')}  updated: {entry.get('updated_at', '')}")
        return 0
    with board_lock(path):
        board = load_board(path)
        if action == "add":
            entry = memory_add(
                board,
                args.kind,
                summary=getattr(args, "summary", None),
                content=getattr(args, "content", None),
                title=getattr(args, "title", None),
                evidence=getattr(args, "evidence", "") or "",
                refs=args.refs,
                source=args.source,
                upsert=getattr(args, "upsert", False),
                supports=getattr(args, "supports", None),
            )
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(
                    f"added memory {entry['id']} [{entry['kind']}] {entry.get('title', '')}: "
                    f"{_clip(memory_text(entry), 160)}"
                )
            return 0
        if action == "update":
            entry = memory_update(
                board,
                args.entry_id,
                kind=args.kind,
                content=getattr(args, "content", None),
                summary=getattr(args, "summary", None),
                title=getattr(args, "title", None),
                evidence=getattr(args, "evidence", None),
                refs=args.refs,
                source=args.source,
                upsert=getattr(args, "upsert", False),
                supports=getattr(args, "supports", None),
            )
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(
                    f"updated memory {entry['id']} [{entry['kind']}] {entry.get('title', '')}: "
                    f"{_clip(memory_text(entry), 160)}"
                )
            return 0
        if action == "delete":
            entry = memory_delete(board, args.entry_id)
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"deleted memory {entry['id']}")
                if entry.get("invalidated_ideas"):
                    emit("stale ideas: " + ", ".join(entry["invalidated_ideas"]))
            return 0
    raise BoardError(f"unknown memory action: {action}")


def cmd_idea(args: argparse.Namespace, path: Path) -> int:
    action = args.action
    if action == "list":
        board = load_board(path)
        items = board.get("ideas", [])
        if args.status:
            items = [x for x in items if x.get("status") == args.status]
        if args.json:
            print_json(items)
        else:
            emit(format_idea_table(items, max_chars=args.max_chars))
        return 0
    if action == "search":
        board = load_board(path)
        query = args.query if args.query is not None else args.query_pos
        if not query:
            raise BoardError("query is required")
        q = _norm_text(query)
        items = [
            x
            for x in board.get("ideas", [])
            if q in _norm_text(x.get("content", "")) or q in _norm_text(x.get("result", ""))
        ]
        if args.json:
            print_json(items)
        else:
            emit(format_idea_table(items, max_chars=args.max_chars))
        return 0
    with board_lock(path):
        board = load_board(path)
        if action == "add":
            entry = idea_add(
                board,
                args.content,
                status=args.status,
                result=args.result,
                refs=args.refs,
                upsert=getattr(args, "upsert", False),
                from_=getattr(args, "from_", None),
            )
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"added idea {entry['id']} [{entry['status']}]: {_clip(entry['content'], 160)}")
            return 0
        if action == "update":
            entry = idea_update(
                board,
                args.idea_id,
                status=args.status,
                result=args.result,
                refs=args.refs,
                from_=getattr(args, "from_", None),
            )
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"updated idea {entry['id']} [{entry['status']}]: {_clip(entry['content'], 120)}")
            return 0
        if action == "claim":
            entry = idea_claim(board, args.idea_id, args.worker, ttl=getattr(args, "ttl", 900))
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"claimed idea {entry['id']} by {entry['worker']} ttl={entry.get('ttl')}s")
            return 0
        if action == "heartbeat":
            entry = idea_heartbeat(board, args.idea_id, args.worker)
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"heartbeat idea {entry['id']} by {entry['worker']}")
            return 0
        if action == "release":
            entry = idea_release(board, args.idea_id, args.worker)
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"released idea {entry['id']} status={entry['status']}")
            return 0
        if action == "conclude":
            entry = idea_conclude(board, args.idea_id, args.worker, args.status, args.result, to_fact=getattr(args, "to_fact", ""))
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"concluded idea {entry['id']} [{entry['status']}]: {_clip(entry['result'], 160)}")
            return 0
        if action == "expire":
            expired = idea_expire(board)
            save_board(path, board)
            if args.json:
                print_json({"expired": expired})
            else:
                emit("expired: " + (", ".join(expired) if expired else "(none)"))
            return 0
        if action == "delete":
            entry = idea_delete(board, args.idea_id)
            save_board(path, board)
            if args.json:
                print_json(entry)
            else:
                emit(f"deleted idea {entry['id']}")
            return 0
    raise BoardError(f"unknown idea action: {action}")


def _family_value(values: list[str] | None) -> str | None:
    if not values:
        return None
    if values[0] == "set":
        values = values[1:]
    return normalize_family(" ".join(values))


def cmd_family(args: argparse.Namespace, path: Path) -> int:
    with board_lock(path):
        board = load_board(path)
        value = _family_value(args.value)
        if args.clear:
            board["family"] = ""
            board["fingerprint"] = {}
            save_board(path, board)
        elif value is not None:
            if not value:
                raise BoardError("family cannot be empty")
            board["family"] = value
            board["fingerprint"] = {}
            save_board(path, board)
        family = board.get("family", "")
    if args.json:
        print_json({"family": family})
    else:
        emit(family or "(no family)")
    return 0


def cmd_playbook(args: argparse.Namespace, path: Path) -> int:
    with board_lock(path):
        board = load_board(path)
        value = None
        if args.file:
            value = Path(args.file).expanduser().read_text(encoding="utf-8")
        elif args.value:
            values = list(args.value)
            if values and values[0] == "set":
                values = values[1:]
            value = "\n".join(values)
        if args.clear:
            board["playbook"] = ""
            save_board(path, board)
        elif value is not None:
            board["playbook"] = str(value).strip()
            save_board(path, board)
        playbook = board.get("playbook", "")
    if args.json:
        print_json({"playbook": playbook})
    else:
        emit(playbook or "(no playbook)")
    return 0


def cmd_fingerprint(args: argparse.Namespace, path: Path) -> int:
    with board_lock(path):
        board = load_board(path)
        fp = board_fingerprint(board)
        if args.rebuild or not board.get("fingerprint"):
            board["fingerprint"] = fp
            save_board(path, board)
    print_json(fp or {})
    return 0


def cmd_reason(args: argparse.Namespace, path: Path) -> int:
    action = args.action
    with board_lock(path):
        board = load_board(path)
        if action == "claim":
            value = reason_claim(board, args.worker, ttl=getattr(args, "ttl", 300))
        elif action == "heartbeat":
            value = reason_heartbeat(board, args.worker)
        elif action == "release":
            value = reason_release(board, args.worker)
        elif action == "expire":
            value = {"expired": reason_expire(board)}
        else:
            value = board.get("reason")
        save_board(path, board)
    if args.json:
        print_json(value or {})
    else:
        if action == "expire":
            print("reason expired" if value.get("expired") else "reason not expired")
        elif value:
            print(f"reason worker={value.get('worker')} heartbeat={value.get('heartbeat_at')} ttl={value.get('ttl')}")
        else:
            print("(no reason lease)")
    return 0


def cmd_complete(args: argparse.Namespace, path: Path) -> int:
    with board_lock(path):
        board = load_board(path)
        if args.clear:
            board["complete"] = None
        else:
            if not args.description:
                raise BoardError("--description is required unless --clear")
            board_complete(board, args.description, args.from_ids, force=getattr(args, "force", False))
        save_board(path, board)
        value = board.get("complete")
    if args.json:
        print_json(value or {})
    else:
        emit(str((value or {}).get("description") or "(not complete)"))
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    import shutil

    root = Path(tempfile.mkdtemp(prefix="board-selftest-"))
    try:
        path = root / "board.json"
        board = load_board(path)
        assert board["memory"] == [] and board["ideas"] == []
        assert board_context(board) == ""

        m1 = memory_add(board, "fact", "port 80 is nginx", refs=["http"], source="test")
        assert m1["id"] == "m001"
        try:
            memory_add(board, "fact", "port 80 is nginx")
            raise AssertionError("duplicate should fail")
        except BoardError:
            pass
        m2 = memory_add(board, "failure", "SSTI in name is blocked", source="test")
        assert m2["id"] == "m002"
        memory_update(board, "m1", content="port 80 is nginx 1.24")
        assert board["memory"][0]["content"].endswith("1.24")

        i1 = idea_add(board, "try SSTI in name parameter", status="pending")
        assert i1["id"] == "i001"
        idea_update(board, "i1", status="testing", result="payload reflected")
        try:
            idea_update(board, "i1", status="failed", result="")
            raise AssertionError("failed without result should fail")
        except BoardError:
            pass
        idea_update(board, "i1", status="verified", result="executed id; evidence refs/e1")
        assert board["ideas"][0]["status"] == "verified"

        memory_delete(board, "m002")
        idea_delete(board, "i001")
        assert len(board["memory"]) == 1 and len(board["ideas"]) == 0

        save_board(path, board)
        loaded = load_board(path)
        assert loaded["memory"][0]["id"] == "m001"

        # handoff: auto / set / clear
        h = handoff_auto(loaded)
        assert "目标" in h
        handoff_set(loaded, "next: test handoff", source="test")
        assert loaded["handoff"] == "next: test handoff"
        assert "Handoff:" in board_context(loaded, max_chars=4000)
        handoff_set(loaded, "next: updated handoff", source="test")
        assert loaded["handoff_history"] and loaded["handoff_history"][-1]["text"] == "next: test handoff"
        loaded["handoff"] = ""

        # single-writer candidate queue
        c1 = candidate_add(loaded, "memory", {"kind": "fact", "title": "candfact", "summary": "cand fact one"}, worker="w1")
        r1 = candidate_merge(loaded, 8)
        assert r1 and r1[0]["status"] in ("applied", "merged")
        c2 = candidate_add(loaded, "memory", {"kind": "fact", "title": "candfact", "summary": "cand fact one"}, worker="w2")
        r2 = candidate_merge(loaded, 8)
        assert r2 and r2[0]["status"] == "merged"
        assert len([m for m in loaded["memory"] if memory_text(m) == "cand fact one"]) == 1
        c3 = candidate_add(loaded, "memory", {"kind": "fact", "title": "candfact", "summary": "cand fact two"}, worker="w3")
        r3 = candidate_merge(loaded, 8)
        assert r3 and r3[0]["status"] == "conflict"
        c4 = candidate_add(loaded, "idea", {"content": "cand idea", "from": ["m001"]}, worker="w1")
        r4 = candidate_merge(loaded, 8)
        assert r4 and r4[0]["status"] in ("applied", "merged")

        m_edge = memory_add(loaded, "evidence", "edge fact", source="test")
        i_edge = idea_add(loaded, "edge idea", status="pending", from_=[m_edge["id"]], upsert=True)
        assert i_edge["from"] == [m_edge["id"]]
        deleted = memory_delete(loaded, m_edge["id"])
        assert i_edge["id"] in deleted["invalidated_ideas"]
        assert i_edge["stale"] is True and i_edge["from"] == []
        idea_update(loaded, i_edge["id"], status="failed", result="source fact deleted")
        assert i_edge["stale"] is False

        while len(loaded["memory"]) < MEMORY_CAP:
            memory_add(loaded, "note", f"note {len(loaded['memory'])}", source="test")
        try:
            memory_add(loaded, "note", "one too many", source="test")
            raise AssertionError("cap should fail")
        except BoardError:
            pass

        text = board_context(loaded, max_chars=500)
        assert text and len(text) <= 500
        print("PASS: board selftest")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Durable memory/idea board for Pi agents")
    p.add_argument("--board", help="board directory or board.json (default: PI_BOARD_DIR or ./.pi-board)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create/update board")
    init.add_argument("--goal", default=None)
    init.add_argument("--family", default=None)
    init.add_argument("--playbook", default=None)

    goal = sub.add_parser("goal", help="show/set goal")
    goal.add_argument("text", nargs="?", default=None)

    summary = sub.add_parser("summary", help="full board markdown")
    summary.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    context = sub.add_parser("context", help="compact snapshot for prompt injection")
    context.add_argument("--max-chars", type=int, default=5000)
    context.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    check = sub.add_parser("check", help="warn on caps/duplicates/stale ideas")
    check.add_argument("--strict", action="store_true")
    check.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    sub.add_parser("export", help="export whole board as JSON")
    family = sub.add_parser("family", help="show/set structural family")
    family.add_argument("value", nargs="*")
    family.add_argument("--clear", action="store_true")
    playbook = sub.add_parser("playbook", help="show/set reusable playbook")
    playbook.add_argument("value", nargs="*")
    playbook.add_argument("--file")
    playbook.add_argument("--clear", action="store_true")
    fingerprint = sub.add_parser("fingerprint", help="show/rebuild structural fingerprint")
    fingerprint.add_argument("--rebuild", action="store_true")
    reason = sub.add_parser("reason", help="reason lease claim/heartbeat/release")
    reason_sub = reason.add_subparsers(dest="action", required=True)
    reason_claim = reason_sub.add_parser("claim")
    reason_claim.add_argument("--worker", required=True)
    reason_claim.add_argument("--ttl", type=int, default=300)
    reason_heartbeat = reason_sub.add_parser("heartbeat")
    reason_heartbeat.add_argument("--worker", required=True)
    reason_release = reason_sub.add_parser("release")
    reason_release.add_argument("--worker", required=True)
    reason_sub.add_parser("expire")
    reason_status = reason_sub.add_parser("status")
    complete = sub.add_parser("complete", help="mark/unmark the goal as complete")
    complete.add_argument("--description", default="")
    complete.add_argument("--from", dest="from_ids", nargs="*", default=[])
    complete.add_argument("--force", action="store_true")
    complete.add_argument("--clear", action="store_true")
    sub.add_parser("selftest", help="run internal tests")

    handoff = sub.add_parser("handoff", help="one-screen handoff for the next worker")
    handoff_sub = handoff.add_subparsers(dest="action", required=True)
    handoff_show = handoff_sub.add_parser("show")
    handoff_show.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    handoff_show.add_argument("--raw", action="store_true")
    handoff_set_p = handoff_sub.add_parser("set")
    handoff_set_p.add_argument("--text", default="")
    handoff_set_p.add_argument("--file")
    handoff_set_p.add_argument("--source", default="agent")
    handoff_set_p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    handoff_auto_p = handoff_sub.add_parser("auto")
    handoff_auto_p.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    handoff_clear_p = handoff_sub.add_parser("clear")

    cand = sub.add_parser("candidate", help="single-writer candidate queue")
    cand_sub = cand.add_subparsers(dest="action", required=True)
    cand_add = cand_sub.add_parser("add")
    cand_add.add_argument("--kind", required=True, choices=("memory", "idea"))
    cand_add.add_argument("--worker", default="")
    cand_add.add_argument("--source", default="agent")
    cand_add.add_argument("--mkind", choices=MEMORY_KINDS)
    cand_add.add_argument("--title")
    cand_add.add_argument("--summary")
    cand_add.add_argument("--content")
    cand_add.add_argument("--evidence")
    cand_add.add_argument("--refs", nargs="*", default=None)
    cand_add.add_argument("--supports", nargs="*", default=None)
    cand_add.add_argument("--idea-status", choices=IDEA_STATUSES, default=None)
    cand_add.add_argument("--result", default=None)
    cand_add.add_argument("--from", dest="from_", nargs="*", default=None)
    cand_add.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    cand_list = cand_sub.add_parser("list")
    cand_list.add_argument("--status", choices=("pending", "applied", "merged", "conflict", "rejected"))
    cand_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    cand_merge = cand_sub.add_parser("merge")
    cand_merge.add_argument("--max", type=int, default=MERGE_MAX)
    cand_merge.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    cand_reject = cand_sub.add_parser("reject")
    cand_reject.add_argument("cand_id")
    cand_reject.add_argument("--reason", default="")
    cand_reject.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    mem = sub.add_parser("memory", help="memory operations")
    mem_sub = mem.add_subparsers(dest="action", required=True)
    mem_list = mem_sub.add_parser("list")
    mem_list.add_argument("--kind", choices=MEMORY_KINDS)
    mem_list.add_argument("--max-chars", type=int, default=120)
    mem_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    mem_search = mem_sub.add_parser("search")
    mem_search.add_argument("query_pos", nargs="?", default=None)
    mem_search.add_argument("--query", default=None)
    mem_search.add_argument("--max-chars", type=int, default=120)
    mem_search.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    mem_add = mem_sub.add_parser("add")
    mem_add.add_argument("--kind", required=True, choices=MEMORY_KINDS)
    mem_add.add_argument("--title")
    mem_add.add_argument("--summary")
    mem_add.add_argument("--content")  # v1 alias for --summary
    mem_add.add_argument("--evidence")
    mem_add.add_argument("--refs", nargs="*", default=[])
    mem_add.add_argument("--source", default="cli")
    mem_add.add_argument("--upsert", action="store_true")
    mem_add.add_argument("--supports", nargs="*", default=None)
    mem_add.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    mem_update = mem_sub.add_parser("update")
    mem_update.add_argument("entry_id")
    mem_update.add_argument("--kind", choices=MEMORY_KINDS)
    mem_update.add_argument("--title")
    mem_update.add_argument("--summary")
    mem_update.add_argument("--content")  # v1 alias for --summary
    mem_update.add_argument("--evidence")
    mem_update.add_argument("--refs", nargs="*")
    mem_update.add_argument("--source")
    mem_update.add_argument("--supports", nargs="*", default=None)
    mem_update.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    mem_show = mem_sub.add_parser("show")
    mem_show.add_argument("entry_id")
    mem_show.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    mem_delete = mem_sub.add_parser("delete")
    mem_delete.add_argument("entry_id")
    mem_delete.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    idea = sub.add_parser("idea", help="idea operations")
    idea_sub = idea.add_subparsers(dest="action", required=True)
    idea_list = idea_sub.add_parser("list")
    idea_list.add_argument("--status", choices=IDEA_STATUSES)
    idea_list.add_argument("--max-chars", type=int, default=100)
    idea_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_search = idea_sub.add_parser("search")
    idea_search.add_argument("query_pos", nargs="?", default=None)
    idea_search.add_argument("--query", default=None)
    idea_search.add_argument("--max-chars", type=int, default=100)
    idea_search.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_add = idea_sub.add_parser("add")
    idea_add.add_argument("--content", required=True)
    idea_add.add_argument("--status", default="pending", choices=IDEA_STATUSES)
    idea_add.add_argument("--result", default="")
    idea_add.add_argument("--refs", nargs="*", default=[])
    idea_add.add_argument("--upsert", action="store_true")
    idea_add.add_argument("--from", dest="from_", nargs="*", default=None)
    idea_add.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_update = idea_sub.add_parser("update")
    idea_update.add_argument("idea_id")
    idea_update.add_argument("--status", choices=IDEA_STATUSES)
    idea_update.add_argument("--result")
    idea_update.add_argument("--refs", nargs="*")
    idea_update.add_argument("--from", dest="from_", nargs="*", default=None)
    idea_update.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_claim = idea_sub.add_parser("claim")
    idea_claim.add_argument("idea_id")
    idea_claim.add_argument("--worker", required=True)
    idea_claim.add_argument("--ttl", type=int, default=900)
    idea_claim.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_heartbeat = idea_sub.add_parser("heartbeat")
    idea_heartbeat.add_argument("idea_id")
    idea_heartbeat.add_argument("--worker", required=True)
    idea_heartbeat.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_release = idea_sub.add_parser("release")
    idea_release.add_argument("idea_id")
    idea_release.add_argument("--worker", required=True)
    idea_release.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_conclude = idea_sub.add_parser("conclude")
    idea_conclude.add_argument("idea_id")
    idea_conclude.add_argument("--worker", required=True)
    idea_conclude.add_argument("--status", required=True, choices=["verified", "failed", "skipped"])
    idea_conclude.add_argument("--result", required=True)
    idea_conclude.add_argument("--to-fact", default="")
    idea_conclude.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_expire = idea_sub.add_parser("expire")
    idea_expire.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    idea_delete = idea_sub.add_parser("delete")
    idea_delete.add_argument("idea_id")
    idea_delete.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    return p


def main(argv: list[str] | None = None) -> int:
    # Keep UTF-8 stable when the extension captures stdout on Windows.
    with contextlib.suppress(Exception):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    parser = build_parser()
    args = parser.parse_args(argv)
    path = resolve_board_path(args.board)
    try:
        if args.command == "selftest":
            return cmd_selftest(args)
        if args.command == "init":
            return cmd_init(args, path)
        if args.command == "goal":
            return cmd_goal(args, path)
        if args.command == "summary":
            return cmd_summary(args, path)
        if args.command == "context":
            return cmd_context(args, path)
        if args.command == "check":
            return cmd_check(args, path)
        if args.command == "export":
            return cmd_export(args, path)
        if args.command == "family":
            return cmd_family(args, path)
        if args.command == "playbook":
            return cmd_playbook(args, path)
        if args.command == "fingerprint":
            return cmd_fingerprint(args, path)
        if args.command == "reason":
            return cmd_reason(args, path)
        if args.command == "complete":
            return cmd_complete(args, path)
        if args.command == "handoff":
            return cmd_handoff(args, path)
        if args.command == "candidate":
            return cmd_candidate(args, path)
        if args.command == "memory":
            return cmd_memory(args, path)
        if args.command == "idea":
            return cmd_idea(args, path)
        parser.error(f"unknown command: {args.command}")
    except BoardError as exc:
        print(f"board: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
