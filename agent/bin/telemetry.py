#!/usr/bin/env python3
"""M0 append-only sanitized telemetry with event allowlist + hash chain + checkpoint.

Key M0 properties:
  * TBENCH_EVENT_TRACE defaults to 0 (Run A default); Run B must set it to 1.
  * run.json is written as a run manifest even when event tracing is disabled.
  * Event payloads are filtered by an event_type allowlist (unknown fields dropped);
    recursive secret redaction is a second layer.
  * Event hash chain: event_seq / prev_event_hash / event_hash (GENESIS_HASH first).
  * Periodic checkpoint (run-checkpoint.json, every N events + seq=1) + final checkpoint CLI.
  * Writes are serialized with a cross-process lock file; failures never raise.
  * CLI: append / validate / stats / checkpoint / tail.

Note: hash chain detects accidental corruption/reordering/partial edits; it is not
cryptographic proof against an attacker who can rewrite both events and checkpoints.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
EVENT_TRACE_DEFAULT = "0"
GENESIS_HASH = "GENESIS_HASH"
CHECKPOINT_EVERY_DEFAULT = 100

REQUIRED_FIELDS = (
    "schema_version", "event_id", "event_seq", "prev_event_hash", "event_hash",
    "timestamp", "run_id", "challenge_id", "boot_id", "actor", "event_type",
    "object_refs", "payload", "config_hash",
)

DEFAULT_CONFIG: dict[str, str] = {
    "TBENCH_EVENT_TRACE": "0",
    "TBENCH_STATE_V1": "0",
    "TBENCH_COVERAGE_DAG": "0",
    "TBENCH_PLANNER_FEEDBACK": "0",
    "TBENCH_VERIFIER_V1": "0",
    "TBENCH_COMMIT_V1": "0",
    "TBENCH_ADAPTIVE_SCHEDULER": "0",
    "AUTO_TEAM_POLICY": "legacy",
    "TBENCH_MAX_SECONDS": "21600",
    "TBENCH_AUTO_TEAM": "all",
    "TBENCH_AUTO_TEAM_SCORE": "600",
    "TBENCH_AUTO_TEAM_TIMEOUT_S": "300",
    "TBENCH_AUTO_RECON": "0",
    "TBENCH_AUTO_VERIFY": "0",
    "TBENCH_AUTO_VETERAN": "0",
    "TBENCH_TRIAGE": "0",
    "TBENCH_COMMANDER_ONLY": "0",
    "TBENCH_STALL_CLOSE_S": "900",
    "TBENCH_SOLVED_HOLD_S": "600",
    "TBENCH_TOUCH_MAX": "6",
    "TBENCH_REOPEN_MAX": "3",
    "TBENCH_BACKLOG": "1",
    "TBENCH_THINKING_POLICY": "hybrid",
    "TBENCH_TIME_SCALE": "1",
    "TBENCH_FINISH_MIN_LEFT": "0",
    "TBENCH_EGRESS_PROXY": "0",
}
CONFIG_KEYS = tuple(sorted(set(DEFAULT_CONFIG) | {
    "TBENCH_THINKING", "MODEL_NAME", "TBENCH_IMAGE_VERSION", "TBENCH_CODE_REV",
    "TBENCH_IMAGE_DIGEST", "TBENCH_BOOT_ID",
}))

EVENT_PAYLOAD_ALLOWLIST: dict[str, set[str]] = {
    "run_started": {"max_seconds", "model", "auto_team", "triage", "commander_only", "thinking_policy", "code_revision", "image_digest"},
    "challenge_started": {"already_owned", "addr_count", "difficulty", "score", "flag_total", "triage_mode"},
    "challenge_closed": {"gone", "flags", "flag_total", "completed", "age_s", "forced", "reason_code", "actor"},
    "worker_spawned": {"job_id", "worker_id", "agent", "work_item_id", "timeout_s", "parent_job_id", "method_class", "dispatch_reason"},
    "worker_completed": {"job_id", "worker_id", "agent", "status", "elapsed_s", "work_item_id", "error", "result_status"},
    "worker_timeout": {"job_id", "worker_id", "agent", "timeout_s", "elapsed_s", "work_item_id"},
    "fact_appended": {"fact_id", "kind", "status", "claim_type", "method", "has_evidence", "scope_hash", "evidence_ref", "content_hash", "length"},
    "work_item_created": {"work_item_id", "agent", "method_class", "status", "goal_id", "revision"},
    "work_item_updated": {"work_item_id", "job_id", "status", "agent", "method_class", "goal_id", "revision"},
    "coverage_updated": {"method", "status", "tries", "fails", "finds", "node_id", "coverage_state"},
    "flag_candidate_created": {"candidate_id", "source", "evidence_len"},
    "flag_submitted": {"candidate_id", "http_status", "result", "verified", "matched_flag_index", "awarded", "finished"},
    "verification_completed": {"commit_id", "challenge_id", "verification_id", "verification_status", "level", "candidate_id", "method", "evidence_refs", "limitations"},
    "commit_state_changed": {"commit_id", "challenge_id", "from_state", "to_state", "candidate_level", "source", "verification_status", "reason_code", "state_version"},
    "commit_ledger_logged": {"challenge_id", "candidate_id", "verdict", "state_before", "commit_id"},
    "resource_usage_recorded": {"challenge_id", "resource_type", "amount", "unit", "source"},
    "scheduler_decision_recorded": {"decision_id", "challenge_id", "policy", "decision_kind", "action", "applied"},
    "state_object_appended": {"action", "revision", "object"},
    "negative_result_appended": {"action", "revision", "object"},
}

SENSITIVE_KEY_RE = re.compile(
    r"(?:password|passwd|secret|cookie|authorization|api[_-]?key|apikey|"
    r"private[_-]?key|credential|^token$|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|^flag$|flag[_-]?value|^answer$|_token$|_secret$|_password$|_passwd$)",
    re.I,
)
SAFE_TOKEN_KEYS = {
    "token_usage", "token_input", "token_output", "token_count", "tokens",
    "token_input_tokens", "token_output_tokens", "token_total",
}
FLAG_RE = re.compile(r"\b(?:flag|ctf|dasctf|ctf2|ctfy|tsec|tcyb)\{[^}\s]{1,512}\}", re.I)
BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
EVENT_SEQ = 0


def _work_dir(work_dir: str | os.PathLike | None = None) -> Path:
    return Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")


def _telemetry_dir(work_dir: str | os.PathLike | None = None) -> Path:
    return _work_dir(work_dir) / "telemetry"


def event_trace_enabled() -> bool:
    v = str(os.environ.get("TBENCH_EVENT_TRACE", EVENT_TRACE_DEFAULT)).strip().lower()
    return v not in ("0", "false", "off", "no", "disable", "disabled", "")


def checkpoint_interval() -> int:
    try:
        return max(1, int(os.environ.get("TBENCH_CHECKPOINT_EVERY") or CHECKPOINT_EVERY_DEFAULT))
    except Exception:
        return CHECKPOINT_EVERY_DEFAULT


def _redact_string(value: str, limit: int = 500) -> str:
    s = str(value)
    s = FLAG_RE.sub("[REDACTED_FLAG]", s)
    s = BEARER_RE.sub("Bearer [REDACTED]", s)
    if len(s) > limit:
        s = s[:limit] + "…"
    return s


def _is_sensitive_key(key: str) -> bool:
    kl = str(key).strip().lower().replace("-", "_")
    if kl in SAFE_TOKEN_KEYS:
        return False
    return bool(SENSITIVE_KEY_RE.search(kl))


def sanitize(value: Any, depth: int = 0) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _redact_string(value)
    if depth >= 5:
        return "[TRUNCATED_DEPTH]"
    if isinstance(value, (list, tuple)):
        return [sanitize(v, depth + 1) for v in list(value)[:40]]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:80]:
            ks = str(k)
            if _is_sensitive_key(ks):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = sanitize(v, depth + 1)
        return out
    return _redact_string(str(value))


def filter_payload(event_type: str, payload: Any) -> dict[str, Any]:
    """Return only allowlisted fields for this event type, then sanitize values."""
    if not isinstance(payload, dict):
        return {}
    allowed = EVENT_PAYLOAD_ALLOWLIST.get(str(event_type or ""), set())
    if not allowed:
        return {}
    out: dict[str, Any] = {}
    for k, v in payload.items():
        if k in allowed:
            out[k] = sanitize(v)
    return out


def telemetry_config() -> dict[str, str]:
    cfg: dict[str, str] = {}
    for k in CONFIG_KEYS:
        v = os.environ.get(k)
        if v is not None and v != "":
            cfg[k] = str(v)
        elif k in DEFAULT_CONFIG:
            cfg[k] = DEFAULT_CONFIG[k]
    return cfg


def config_sources() -> dict[str, str]:
    out: dict[str, str] = {}
    for k in CONFIG_KEYS:
        if k in DEFAULT_CONFIG:
            out[k] = "environment" if os.environ.get(k) not in (None, "") else "default"
        elif os.environ.get(k) not in (None, ""):
            out[k] = "environment"
    return out


def effective_config() -> dict[str, str]:
    return telemetry_config()


def config_hash() -> str:
    override = str(os.environ.get("TBENCH_CONFIG_HASH") or "").strip()
    if override:
        return override[:128]
    cfg = effective_config()
    canon = json.dumps(cfg, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _new_event_id() -> str:
    global EVENT_SEQ
    EVENT_SEQ += 1
    return f"evt-{int(time.time() * 1000):x}-{os.getpid():x}-{EVENT_SEQ:x}-{secrets.token_hex(3)}"


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except Exception:
        return None


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    os.replace(tmp, path)


def ensure_run(work_dir: str | os.PathLike | None = None, run_id: str | None = None) -> dict[str, Any]:
    tdir = _telemetry_dir(work_dir)
    run_path = tdir / "run.json"
    existing = _read_json(run_path)
    if existing and existing.get("run_id"):
        return existing
    rid = str(run_id or os.environ.get("TBENCH_RUN_ID") or "").strip()
    if not rid:
        started = str(os.environ.get("TBENCH_RUN_STARTED") or "").strip()
        rid = f"run-{started or int(time.time() * 1000)}"
    cfg = effective_config()
    info = {
        "schema_version": SCHEMA_VERSION,
        "run_id": rid,
        "created_at": _utc_now(),
        "boot_id": str(os.environ.get("TBENCH_BOOT_ID") or ""),
        "code_revision": str(os.environ.get("TBENCH_CODE_REV") or ""),
        "image_digest": str(os.environ.get("TBENCH_IMAGE_DIGEST") or os.environ.get("TBENCH_IMAGE_VERSION") or ""),
        "config_hash": config_hash(),
        "effective_config": cfg,
        "config_sources": config_sources(),
        "config": cfg,
    }
    try:
        tdir.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(run_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        try:
            os.write(fd, json.dumps(info, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        finally:
            os.close(fd)
    except FileExistsError:
        got = _read_json(run_path)
        if got and got.get("run_id"):
            return got
    except Exception:
        return info
    return _read_json(run_path) or info


def _read_boot(work_dir: str | os.PathLike | None, code: str) -> str:
    if not code:
        return ""
    try:
        raw = _read_json(_work_dir(work_dir) / "teams" / code / "BOOT.json")
        return str((raw or {}).get("boot_id") or "")
    except Exception:
        return ""


def _append_raw(path: Path, line: str) -> None:
    """Low-level append (prefer append_event/append_prebuilt_event for chain)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, (line + "\n").encode("utf-8"))
    finally:
        os.close(fd)


@contextlib.contextmanager
def _events_lock(tdir: Path, timeout: float = 5.0):
    tdir.mkdir(parents=True, exist_ok=True)
    lock = tdir / ".events.lock"
    end = time.time() + timeout
    fd = None
    while fd is None:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, str(os.getpid()).encode("ascii", "ignore"))
            except Exception:
                pass
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > 30.0:
                    lock.unlink()
                    continue
            except Exception:
                pass
            if time.time() > end:
                raise TimeoutError("telemetry lock timeout")
            time.sleep(0.01)
    try:
        yield
    finally:
        try:
            if fd is not None:
                os.close(fd)
        except Exception:
            pass
        try:
            lock.unlink()
        except Exception:
            pass


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def event_hash_for(body: dict[str, Any], prev_hash: str) -> str:
    clean = {k: v for k, v in body.items() if k != "event_hash"}
    raw = _canonical_json(clean) + "|" + str(prev_hash)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _head_from_log(events_path: Path) -> dict[str, Any]:
    head = {"event_seq": 0, "event_hash": GENESIS_HASH, "event_count": 0, "run_id": "", "config_hash": ""}
    if not events_path.exists():
        return head
    try:
        lines = [ln for ln in events_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        for ln in reversed(lines):
            try:
                ev = json.loads(ln)
            except Exception:
                continue
            if isinstance(ev, dict) and isinstance(ev.get("event_seq"), int) and isinstance(ev.get("event_hash"), str):
                return {
                    "event_seq": int(ev["event_seq"]), "event_hash": ev["event_hash"],
                    "event_count": int(ev["event_seq"]), "run_id": str(ev.get("run_id") or ""),
                    "config_hash": str(ev.get("config_hash") or ""),
                }
    except Exception:
        pass
    return head


def _read_head(tdir: Path) -> dict[str, Any]:
    h = _read_json(tdir / "run-head.json")
    if h and isinstance(h.get("event_seq"), int) and isinstance(h.get("event_hash"), str):
        return h
    return _head_from_log(tdir / "events.jsonl")


def _write_checkpoint_locked(tdir: Path, head: dict[str, Any]) -> dict[str, Any]:
    cp = {
        "run_id": str(head.get("run_id") or ""),
        "event_seq": int(head.get("event_seq") or 0),
        "event_count": int(head.get("event_count") or head.get("event_seq") or 0),
        "last_event_hash": str(head.get("event_hash") or GENESIS_HASH),
        "config_hash": str(head.get("config_hash") or config_hash()),
        "checkpoint_at": _utc_now(),
    }
    _write_json_atomic(tdir / "run-checkpoint.json", cp)
    return cp


def append_prebuilt_event(event: dict[str, Any], *, work_dir: str | os.PathLike | None = None) -> dict[str, Any] | None:
    """Append an already-shaped outer event with allowlist + hash chain + lock.

    Used by internal state/verifier/scheduler modules even if TBENCH_EVENT_TRACE=0;
    those modules are only invoked when their own feature flags are enabled.
    """
    if not isinstance(event, dict):
        return None
    try:
        info = ensure_run(work_dir, run_id=str(event.get("run_id") or "") or None)
        base = dict(event)
        base["schema_version"] = int(base.get("schema_version") or SCHEMA_VERSION)
        base["event_id"] = str(base.get("event_id") or _new_event_id())
        base["timestamp"] = str(base.get("timestamp") or _utc_now())
        base["run_id"] = str(base.get("run_id") or info.get("run_id") or "")
        base["challenge_id"] = base.get("challenge_id") or None
        base["boot_id"] = base.get("boot_id") or None
        base["actor"] = str(base.get("actor") or "system")[:80]
        base["event_type"] = str(base.get("event_type") or "unknown")[:80]
        base["object_refs"] = [sanitize(str(x))[:300] for x in (base.get("object_refs") or [])][:20]
        base["payload"] = filter_payload(base["event_type"], base.get("payload") or {})
        base["config_hash"] = str(info.get("config_hash") or config_hash())
        tdir = _telemetry_dir(work_dir)
        events_path = tdir / "events.jsonl"
        with _events_lock(tdir):
            head = _read_head(tdir)
            seq = int(head.get("event_seq") or 0) + 1
            prev_hash = str(head.get("event_hash") or GENESIS_HASH)
            base["event_seq"] = seq
            base["prev_event_hash"] = prev_hash
            base["event_hash"] = event_hash_for(base, prev_hash)
            line = json.dumps(base, ensure_ascii=False, separators=(",", ":"))
            if len(line.encode("utf-8")) > 16000:
                base["payload"] = {"truncated": True}
                base["event_hash"] = event_hash_for(base, prev_hash)
                line = json.dumps(base, ensure_ascii=False, separators=(",", ":"))
            _append_raw(events_path, line)
            new_head = {
                "run_id": str(base.get("run_id") or ""),
                "event_seq": seq,
                "event_count": seq,
                "event_hash": str(base["event_hash"]),
                "config_hash": str(base.get("config_hash") or ""),
                "updated_at": _utc_now(),
            }
            _write_json_atomic(tdir / "run-head.json", new_head)
            if seq == 1 or seq % checkpoint_interval() == 0:
                _write_checkpoint_locked(tdir, new_head)
        return base
    except Exception:
        return None


def append_event(
    event_type: str,
    payload: dict[str, Any] | None = None,
    *,
    challenge_id: str | None = None,
    boot_id: str | None = None,
    actor: str = "system",
    refs: list[str] | tuple[str, ...] | None = None,
    work_dir: str | os.PathLike | None = None,
    run_id: str | None = None,
    sanitize_payload: bool = True,
) -> dict[str, Any] | None:
    """Append one filtered/sanitized event if TBENCH_EVENT_TRACE is enabled."""
    if not event_trace_enabled():
        return None
    try:
        code = str(challenge_id or "").strip()
        info = ensure_run(work_dir, run_id=run_id)
        bid = boot_id if boot_id is not None else _read_boot(work_dir, code)
        raw_payload = payload if isinstance(payload, dict) else {}
        filtered = filter_payload(event_type, raw_payload) if sanitize_payload else raw_payload
        ev = {
            "schema_version": SCHEMA_VERSION,
            "event_id": _new_event_id(),
            "timestamp": _utc_now(),
            "run_id": str(info.get("run_id") or ""),
            "challenge_id": code or None,
            "boot_id": str(bid or "") or None,
            "actor": str(actor or "system")[:80],
            "event_type": str(event_type or "unknown")[:80],
            "object_refs": [str(x)[:300] for x in (refs or [])][:20],
            "payload": filtered,
            "config_hash": str(info.get("config_hash") or config_hash()),
        }
        return append_prebuilt_event(ev, work_dir=work_dir)
    except Exception:
        return None


def write_checkpoint(work_dir: str | os.PathLike | None = None, *, force: bool = True) -> dict[str, Any] | None:
    try:
        tdir = _telemetry_dir(work_dir)
        if not (tdir / "events.jsonl").exists() and not (tdir / "run-head.json").exists():
            return None
        with _events_lock(tdir):
            head = _read_head(tdir)
            if int(head.get("event_seq") or 0) <= 0 and not (tdir / "events.jsonl").exists():
                return None
            return _write_checkpoint_locked(tdir, head)
    except Exception:
        return None


def _checkpoint_validate(tdir: Path, total: int, events_by_seq: dict[int, dict[str, Any]], strict: bool) -> tuple[bool, list[dict[str, Any]]]:
    errors: list[dict[str, Any]] = []
    cp_path = tdir / "run-checkpoint.json"
    if not cp_path.exists():
        if strict and total > 0:
            errors.append({"error": "missing_checkpoint"})
        return not errors, errors
    cp = _read_json(cp_path)
    if not cp:
        errors.append({"error": "invalid_checkpoint"})
        return False, errors
    try:
        seq = int(cp.get("event_seq") or 0)
        count = int(cp.get("event_count") or 0)
        last_hash = str(cp.get("last_event_hash") or "")
    except Exception:
        errors.append({"error": "bad_checkpoint_fields"})
        return False, errors
    if count != seq:
        errors.append({"error": "checkpoint_count_seq_mismatch"})
    if seq == 0:
        if last_hash != GENESIS_HASH:
            errors.append({"error": "checkpoint_genesis_hash_mismatch"})
    else:
        ev = events_by_seq.get(seq)
        if not ev:
            errors.append({"error": "checkpoint_seq_missing_in_log", "event_seq": seq})
        elif str(ev.get("event_hash") or "") != last_hash:
            errors.append({"error": "checkpoint_hash_mismatch", "event_seq": seq})
    return not errors, errors


def _validate_work(work_dir: str | os.PathLike | None = None, strict: bool = False) -> dict[str, Any]:
    tdir = _telemetry_dir(work_dir)
    path = tdir / "events.jsonl"
    run_path = tdir / "run.json"
    out: dict[str, Any] = {
        "ok": True,
        "path": str(path),
        "exists": path.exists(),
        "total": 0,
        "bad_lines": [],
        "errors": [],
        "duplicate_event_ids": [],
        "missing_required": [],
        "payload_extra_fields": [],
        "chain_errors": [],
        "sensitive_pattern_hits": 0,
        "event_types": {},
        "challenges": [],
        "runs": [],
        "missing_run_metadata": not run_path.exists(),
        "checkpoint_ok": True,
        "checkpoint_errors": [],
    }
    if not path.exists():
        return out
    try:
        out["bytes"] = path.stat().st_size
    except Exception:
        out["bytes"] = 0
    seen_ids: set[str] = set()
    types: dict[str, int] = {}
    challenges: set[str] = set()
    runs: set[str] = set()
    events_by_seq: dict[int, dict[str, Any]] = {}
    prev_hash = GENESIS_HASH
    prev_seq = 0
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception as exc:
        out["errors"].append(f"read_error:{type(exc).__name__}")
        out["ok"] = False
        return out
    for lineno, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        out["total"] += 1
        try:
            ev = json.loads(raw)
        except Exception:
            out["bad_lines"].append(lineno)
            continue
        if not isinstance(ev, dict):
            out["bad_lines"].append(lineno)
            continue
        if FLAG_RE.search(raw):
            out["sensitive_pattern_hits"] += 1
        missing = [k for k in REQUIRED_FIELDS if k not in ev]
        if missing:
            out["missing_required"].append({"line": lineno, "fields": missing})
            prev_hash = ""
            continue
        eid = str(ev.get("event_id") or "")
        if not eid:
            out["errors"].append({"line": lineno, "error": "empty_event_id"})
        elif eid in seen_ids:
            out["duplicate_event_ids"].append(eid)
        else:
            seen_ids.add(eid)
        if ev.get("schema_version") != SCHEMA_VERSION:
            out["errors"].append({"line": lineno, "error": "bad_schema_version"})
        try:
            _dt.datetime.fromisoformat(str(ev.get("timestamp") or "").replace("Z", "+00:00"))
        except Exception:
            out["errors"].append({"line": lineno, "error": "bad_timestamp"})
        if not isinstance(ev.get("payload"), dict):
            out["errors"].append({"line": lineno, "error": "payload_not_object"})
        if not isinstance(ev.get("object_refs"), list):
            out["errors"].append({"line": lineno, "error": "object_refs_not_list"})
        if ev.get("challenge_id") is not None and not isinstance(ev.get("challenge_id"), str):
            out["errors"].append({"line": lineno, "error": "bad_challenge_id"})
        if ev.get("boot_id") is not None and not isinstance(ev.get("boot_id"), str):
            out["errors"].append({"line": lineno, "error": "bad_boot_id"})
        et = str(ev.get("event_type") or "")
        if not et:
            out["errors"].append({"line": lineno, "error": "empty_event_type"})
        types[et] = types.get(et, 0) + 1
        if ev.get("challenge_id"):
            challenges.add(str(ev["challenge_id"]))
        if ev.get("run_id"):
            runs.add(str(ev["run_id"]))
        # Allowlist check.
        if isinstance(ev.get("payload"), dict):
            allowed = EVENT_PAYLOAD_ALLOWLIST.get(et, set())
            extra = sorted(k for k in ev["payload"].keys() if k not in allowed)
            if extra:
                out["payload_extra_fields"].append({"line": lineno, "event_type": et, "fields": extra})
        # Hash chain / sequence checks.
        seq = ev.get("event_seq")
        prev = ev.get("prev_event_hash")
        eh = ev.get("event_hash")
        if not isinstance(seq, int) or seq < 1:
            out["chain_errors"].append({"line": lineno, "error": "bad_event_seq"})
        else:
            if seq != prev_seq + 1:
                out["chain_errors"].append({"line": lineno, "error": "event_seq_gap", "expected": prev_seq + 1, "got": seq})
            if not isinstance(prev, str) or prev != prev_hash:
                out["chain_errors"].append({"line": lineno, "error": "prev_event_hash_mismatch"})
            computed = event_hash_for(ev, str(prev or ""))
            if not isinstance(eh, str) or eh != computed:
                out["chain_errors"].append({"line": lineno, "error": "event_hash_mismatch"})
            if isinstance(seq, int):
                events_by_seq[seq] = ev
            prev_seq = seq
            prev_hash = str(eh or "")
        # For next line after chain mismatch, actual prev hash should still be stored hash for detection continuity.
        if isinstance(eh, str) and eh:
            # Keep chain check following the file's stored sequence; if tampered hash, next mismatch is also visible.
            pass
    out["event_types"] = dict(sorted(types.items()))
    out["challenges"] = sorted(challenges)
    out["runs"] = sorted(runs)
    cp_ok, cp_errors = _checkpoint_validate(tdir, out["total"], events_by_seq, strict)
    out["checkpoint_ok"] = cp_ok
    out["checkpoint_errors"] = cp_errors
    out["ok"] = not (
        out["bad_lines"] or out["errors"] or out["duplicate_event_ids"]
        or out["missing_required"] or out["payload_extra_fields"] or out["chain_errors"]
        or out["checkpoint_errors"]
        or (out["sensitive_pattern_hits"] and strict)
        or (out["missing_run_metadata"] and strict and out["total"] > 0)
    )
    return out


def _cmd_append(args: argparse.Namespace) -> int:
    try:
        payload = json.loads(args.payload) if args.payload else {}
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"payload JSON: {exc}"}))
        return 2
    refs = []
    if args.refs:
        try:
            refs = json.loads(args.refs)
        except Exception:
            refs = [x.strip() for x in str(args.refs).split(",") if x.strip()]
    ev = append_event(
        args.type, payload, challenge_id=args.challenge, boot_id=args.boot,
        actor=args.actor, refs=refs, work_dir=args.work, run_id=args.run_id,
    )
    print(json.dumps({"ok": ev is not None, "event_id": (ev or {}).get("event_id"), "event_seq": (ev or {}).get("event_seq")}, ensure_ascii=False))
    return 0 if ev is not None or not event_trace_enabled() else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="TBench M0 sanitized event telemetry (hash chain + checkpoint)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("append")
    a.add_argument("--type", required=True, dest="type")
    a.add_argument("--challenge", default="")
    a.add_argument("--boot", default=None)
    a.add_argument("--actor", default="cli")
    a.add_argument("--payload", default="{}")
    a.add_argument("--refs", default="")
    a.add_argument("--work", default=None)
    a.add_argument("--run-id", default=None)

    v = sub.add_parser("validate")
    v.add_argument("--work", default=None)
    v.add_argument("--strict", action="store_true")

    s = sub.add_parser("stats")
    s.add_argument("--work", default=None)

    c = sub.add_parser("checkpoint")
    c.add_argument("--work", default=None)

    t = sub.add_parser("tail")
    t.add_argument("--work", default=None)
    t.add_argument("--n", type=int, default=10)

    args = ap.parse_args(argv)
    if args.cmd == "append":
        return _cmd_append(args)
    if args.cmd == "checkpoint":
        cp = write_checkpoint(args.work, force=True)
        print(json.dumps({"ok": cp is not None, "checkpoint": cp}, ensure_ascii=False, indent=1))
        return 0 if cp is not None else 1
    if args.cmd == "validate":
        res = _validate_work(args.work, args.strict)
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0 if res.get("ok") else 1
    if args.cmd == "stats":
        res = _validate_work(args.work, False)
        if res.get("exists"):
            for k in ("bad_lines", "errors", "missing_required", "payload_extra_fields", "chain_errors", "checkpoint_errors"):
                res.pop(k, None)
            res["ok"] = True
        print(json.dumps(res, ensure_ascii=False, indent=1))
        return 0 if res.get("ok", True) else 1
    if args.cmd == "tail":
        path = _telemetry_dir(args.work) / "events.jsonl"
        if not path.exists():
            print("[]")
            return 0
        lines = [l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        out = []
        for raw in lines[-max(1, args.n):]:
            try:
                out.append(sanitize(json.loads(raw)))
            except Exception:
                out.append({"corrupt_line": True})
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
