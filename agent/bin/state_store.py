#!/usr/bin/env python3
"""Palingenesis Phase-1 State Envelope + SQLite projection (default OFF in runtime).

Design:
  * JSONL (`<work>/telemetry/events.jsonl`) is the append-only state event log.
  * SQLite (`<work>/orchestrator.db` or TBENCH_STATE_DB) is the queryable current
    projection; it can be rebuilt deterministically from the JSONL log.
  * Six object types share one versioned Envelope:
    observation / fact / hypothesis / step / coverage / evidence.
  * Nothing here changes legacy facts.jsonl / work_items / coverage.json behavior;
    existing orchestrator tables are left untouched (new tables are state_*).

CLI:
  python3 bin/state_store.py append --work DIR [--action auto|create|update|retract]
  python3 bin/state_store.py rebuild --work DIR
  python3 bin/state_store.py status --work DIR
  python3 bin/state_store.py get --work DIR --id OBJECT_ID
  python3 bin/state_store.py list --work DIR [--challenge CODE] [--type TYPE]
  python3 bin/state_store.py verify --work DIR
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import hashlib
import json
import os
import sqlite3
import sys
import time
import uuid
from pathlib import Path
from typing import Any

_BIN_DIR = Path(__file__).resolve().parent
if str(_BIN_DIR) not in sys.path:
    sys.path.insert(0, str(_BIN_DIR))
import telemetry as _telemetry  # noqa: E402

SCHEMA_VERSION = 1
ENVELOPE_KEYS = {
    "schema_version", "object_id", "object_type", "status", "created_at",
    "updated_at", "run_id", "challenge_id", "boot_id", "source", "scope",
    "relations", "evidence_refs", "payload", "integrity",
}
REQUIRED_KEYS = (
    "schema_version", "object_id", "object_type", "status", "created_at",
    "run_id", "challenge_id", "boot_id", "source", "payload",
)
OBJECT_TYPES = ("observation", "fact", "hypothesis", "step", "coverage", "evidence")
PAYLOAD_REQUIRED_KEYS = {
    "observation": ("claim",),
    "fact": ("claim",),
    "hypothesis": ("claim", "prediction", "falsification"),
    "step": ("goal_id", "task"),
    "coverage": ("node_type", "coverage_state"),
    "evidence": ("evidence_type", "raw_ref", "content_hash"),
}
DEFAULT_STATUS = {
    "observation": "observed",
    "fact": "observed",
    "hypothesis": "proposed",
    "step": "queued",
    "coverage": "unknown",
    "evidence": "captured",
}
COVERAGE_NODE_TYPES = (
    "challenge", "flag_slot", "goal", "entry", "identity",
    "service_relation", "exploit_path", "evidence", "unknown",
)
COVERAGE_STATES = (
    "unknown", "planned", "checked", "supported", "verified",
    "negative_scoped", "contradicted", "stale",
)
COVERAGE_EDGE_RELATIONS = (
    "HAS_FLAG", "HAS_GOAL", "REQUIRES_ENTRY", "USES_IDENTITY",
    "CONNECTS_SERVICE", "SUPPORTS_PATH", "SUPPORTED_BY", "CONTRADICTS",
    "DEPENDS_ON",
)
NEGATIVE_REQUIRED = (
    "negative_id", "challenge_id", "method", "target", "identity", "path",
    "condition", "boot_id", "result", "confidence", "evidence_refs",
    "attempt_count", "created_at", "expires_at", "decay_policy", "retry_policy",
)
NEGATIVE_CONFIDENCE = ("low", "medium", "high", "verified")


class StateError(Exception):
    pass


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _epoch(ts: str | None) -> float:
    try:
        return _dt.datetime.fromisoformat(str(ts or "").replace("Z", "+00:00")).timestamp()
    except Exception:
        return time.time()


def _canonical_hash(env: dict[str, Any]) -> str:
    body = {k: v for k, v in env.items() if k != "integrity"}
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compute_content_hash(env: dict[str, Any]) -> str:
    return _canonical_hash(env)


def validate_negative_result(obj: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(obj, dict):
        return ["negative_not_object"]
    for key in NEGATIVE_REQUIRED:
        if key not in obj:
            errors.append(f"missing:{key}")
    if not isinstance(obj.get("negative_id"), str) or not obj.get("negative_id"):
        errors.append("bad_negative_id")
    for key in ("challenge_id", "method", "target", "identity", "path", "boot_id", "result"):
        if key in obj and not isinstance(obj.get(key), str):
            errors.append(f"bad_{key}")
    if obj.get("confidence") not in NEGATIVE_CONFIDENCE:
        errors.append("bad_confidence")
    if not isinstance(obj.get("condition"), dict):
        errors.append("bad_condition")
    if not isinstance(obj.get("evidence_refs"), list) or any(not isinstance(x, str) for x in obj.get("evidence_refs", [])):
        errors.append("bad_evidence_refs")
    if not isinstance(obj.get("attempt_count"), int) or isinstance(obj.get("attempt_count"), bool) or obj.get("attempt_count", 0) < 1:
        errors.append("bad_attempt_count")
    if not _check_iso(obj.get("created_at")):
        errors.append("bad_created_at")
    if obj.get("expires_at") is not None and not _check_iso(obj.get("expires_at")):
        errors.append("bad_expires_at")
    if not isinstance(obj.get("decay_policy"), str) or not obj.get("decay_policy"):
        errors.append("bad_decay_policy")
    if not isinstance(obj.get("retry_policy"), str) or not obj.get("retry_policy"):
        errors.append("bad_retry_policy")
    if obj.get("confidence") == "verified" and not obj.get("evidence_refs"):
        errors.append("verified_negative_requires_evidence_refs")
    return errors


def _check_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        _dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except Exception:
        return False


def is_fresh_for_boot(env: dict[str, Any], current_boot: str, *, allow_environment_independent: bool = False) -> bool:
    """Missing boot_id is never a wildcard; environment-independent facts need explicit scope."""
    if not current_boot:
        return False
    if str(env.get("boot_id") or "") == str(current_boot):
        return True
    scope = env.get("scope") if isinstance(env.get("scope"), dict) else {}
    if allow_environment_independent and scope.get("environment_independent") is True:
        return True
    return False


def _fact_policy_errors(env: dict[str, Any], existing: dict[str, Any] | None = None) -> list[str]:
    if env.get("object_type") != "fact":
        return []
    status = str(env.get("status") or "")
    old_status = str((existing or {}).get("status") or "")
    errors: list[str] = []
    transitions = {
        "observed": {"suspected", "corroborated", "retracted"},
        "suspected": {"corroborated", "retracted"},
        "corroborated": {"confirmed", "retracted"},
        "confirmed": {"verified", "retracted"},
        "verified": {"retracted"},
        "retracted": set(),
    }
    if old_status and status != old_status:
        if status not in transitions.get(old_status, set()):
            errors.append(f"illegal_fact_transition:{old_status}->{status}")
    if status in ("confirmed", "verified"):
        payload = env.get("payload") if isinstance(env.get("payload"), dict) else {}
        refs = env.get("evidence_refs") if isinstance(env.get("evidence_refs"), list) else []
        method = str(payload.get("verification_method") or "")
        if not method:
            errors.append("missing_verification_method")
        if not refs:
            errors.append("missing_evidence_refs_for_high_trust")
        if status == "verified" and not str(payload.get("verified_by") or ""):
            errors.append("missing_verified_by")
    return errors


def validate_envelope(env: Any, *, require_hash: bool = True) -> list[str]:
    errors: list[str] = []
    if not isinstance(env, dict):
        return ["envelope_not_object"]
    unknown = sorted(set(env.keys()) - ENVELOPE_KEYS)
    if unknown:
        errors.append("unknown_fields:" + ",".join(unknown))
    for key in REQUIRED_KEYS:
        if key not in env:
            errors.append(f"missing:{key}")
    if env.get("schema_version") != SCHEMA_VERSION:
        errors.append("bad_schema_version")
    if not isinstance(env.get("object_id"), str) or not env.get("object_id"):
        errors.append("bad_object_id")
    otype = env.get("object_type")
    if otype not in OBJECT_TYPES:
        errors.append("bad_object_type")
    if not isinstance(env.get("status"), str) or not env.get("status"):
        errors.append("bad_status")
    if not _check_iso(env.get("created_at")):
        errors.append("bad_created_at")
    if "updated_at" in env and not _check_iso(env.get("updated_at")):
        errors.append("bad_updated_at")
    for key in ("run_id", "challenge_id", "boot_id"):
        if key in env and not isinstance(env.get(key), str):
            errors.append(f"bad_{key}")
    source = env.get("source")
    if not isinstance(source, dict):
        errors.append("bad_source")
    else:
        if not isinstance(source.get("actor"), str) or not source.get("actor"):
            errors.append("bad_source_actor")
        if not isinstance(source.get("kind"), str) or not source.get("kind"):
            errors.append("bad_source_kind")
        for opt in ("job_id", "tool"):
            if opt in source and not isinstance(source.get(opt), str):
                errors.append(f"bad_source_{opt}")
    scope = env.get("scope")
    if scope is not None:
        if not isinstance(scope, dict):
            errors.append("bad_scope")
        else:
            for k in ("identity", "target", "path", "condition", "boot_id"):
                if k in scope and not isinstance(scope.get(k), str):
                    errors.append(f"bad_scope_{k}")
            if scope.get("boot_id") and env.get("boot_id") and scope.get("boot_id") != env.get("boot_id"):
                errors.append("boot_scope_mismatch")
    rels = env.get("relations", [])
    if not isinstance(rels, list):
        errors.append("bad_relations")
    else:
        for i, rel in enumerate(rels):
            if not isinstance(rel, dict) or not isinstance(rel.get("relation"), str) or not isinstance(rel.get("target_id"), str):
                errors.append(f"bad_relation[{i}]")
    refs = env.get("evidence_refs", [])
    if not isinstance(refs, list) or any(not isinstance(x, str) for x in refs):
        errors.append("bad_evidence_refs")
    payload = env.get("payload")
    if not isinstance(payload, dict):
        errors.append("bad_payload")
    elif otype in PAYLOAD_REQUIRED_KEYS:
        for k in PAYLOAD_REQUIRED_KEYS[otype]:
            if k not in payload:
                errors.append(f"missing_payload:{k}")
    if otype == "coverage" and isinstance(payload, dict):
        if payload.get("node_type") not in COVERAGE_NODE_TYPES:
            errors.append("bad_coverage_node_type")
        if payload.get("coverage_state") not in COVERAGE_STATES:
            errors.append("bad_coverage_state")
    if otype == "fact":
        # Envelope-level factual claims still obey the fact status policy.
        errors.extend(_fact_policy_errors(env))
    integrity = env.get("integrity")
    if require_hash:
        if not isinstance(integrity, dict) or not isinstance(integrity.get("content_hash"), str) or not integrity.get("content_hash"):
            errors.append("missing_integrity_content_hash")
    if isinstance(integrity, dict):
        for k in ("content_hash", "parent_hash"):
            if k in integrity and not isinstance(integrity.get(k), str):
                errors.append(f"bad_integrity_{k}")
        ch = integrity.get("content_hash")
        if isinstance(ch, str) and ch:
            if not ch.startswith("sha256:"):
                errors.append("bad_content_hash_format")
            elif ch != compute_content_hash(env):
                errors.append("content_hash_mismatch")
    return errors


def _new_object_id(object_type: str) -> str:
    prefix = {"observation": "obs", "fact": "fact", "hypothesis": "hyp", "step": "step", "coverage": "cov", "evidence": "ev"}.get(object_type, "obj")
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def _default_boot(work: Path, challenge_id: str) -> str:
    if not challenge_id:
        return ""
    try:
        raw = json.loads((work / "teams" / challenge_id / "BOOT.json").read_text(encoding="utf-8"))
        return str(raw.get("boot_id") or "")
    except Exception:
        return ""


def normalize_envelope(
    raw: Any,
    *,
    work: Path,
    default_challenge: str = "",
    default_boot: str = "",
    default_source: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Fill optional defaults, sanitize content, compute integrity, validate."""
    if not isinstance(raw, dict):
        return None, ["envelope_not_object"]
    # Copy and drop action-wrapper keys if present only at top-level of CLI input.
    obj = copy.deepcopy(raw)
    unknown = sorted(set(obj.keys()) - ENVELOPE_KEYS)
    if unknown:
        return None, ["unknown_fields:" + ",".join(unknown)]
    otype = str(obj.get("object_type") or "")
    if otype not in OBJECT_TYPES:
        return None, ["bad_object_type"]
    now = _now_iso()
    run_info = _telemetry.ensure_run(work)
    object_id = str(obj.get("object_id") or "") or _new_object_id(otype)
    created_at = str(obj.get("created_at") or now)
    updated_at = str(obj.get("updated_at") or created_at)
    challenge_id = str(obj.get("challenge_id") if obj.get("challenge_id") is not None else (default_challenge or ""))
    boot_id = str(obj.get("boot_id") if obj.get("boot_id") is not None else (default_boot or _default_boot(work, challenge_id)))
    source = obj.get("source")
    if not isinstance(source, dict):
        source = default_source or {"actor": "system", "kind": "state_store"}
    source = dict(source)
    if "actor" not in source:
        source["actor"] = str((default_source or {}).get("actor") or "system")
    if "kind" not in source:
        source["kind"] = str((default_source or {}).get("kind") or "state_store")
    payload = obj.get("payload")
    if not isinstance(payload, dict):
        payload = {}
    # Sanitize content before computing the content hash; stored hash must match replay.
    source = _telemetry.sanitize(source)
    payload = _telemetry.sanitize(payload)
    scope = obj.get("scope")
    if scope is not None:
        scope = _telemetry.sanitize(scope)
    rels = obj.get("relations", [])
    if not isinstance(rels, list):
        rels = []
    rels = _telemetry.sanitize(rels)
    refs = obj.get("evidence_refs", [])
    if not isinstance(refs, list):
        refs = []
    refs = _telemetry.sanitize(refs)
    env: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "object_id": _telemetry.sanitize(object_id),
        "object_type": otype,
        "status": _telemetry.sanitize(str(obj.get("status") or DEFAULT_STATUS[otype])),
        "created_at": created_at,
        "updated_at": updated_at,
        "run_id": str(obj.get("run_id") or run_info.get("run_id") or ""),
        "challenge_id": _telemetry.sanitize(challenge_id),
        "boot_id": _telemetry.sanitize(boot_id),
        "source": source,
        "relations": rels,
        "evidence_refs": refs,
        "payload": payload,
    }
    if scope is not None:
        env["scope"] = scope
    old_integrity = obj.get("integrity") if isinstance(obj.get("integrity"), dict) else {}
    parent_hash = old_integrity.get("parent_hash") if isinstance(old_integrity.get("parent_hash"), str) else None
    content_hash = compute_content_hash(env)
    supplied = old_integrity.get("content_hash")
    if isinstance(supplied, str) and supplied:
        # Recompute after sanitization; only accept supplied hash if content unchanged.
        if supplied.startswith("sha256:") and supplied != content_hash:
            # Try matching against the unsanitized input shape only if it was prebuilt.
            raw_env = {k: v for k, v in env.items() if k != "integrity"}
            # If caller supplied a valid hash of the pre-sanitized object, treat as mismatch.
            return None, ["content_hash_mismatch"]
    integrity: dict[str, str] = {"content_hash": content_hash}
    if parent_hash:
        integrity["parent_hash"] = str(parent_hash)
    env["integrity"] = integrity
    errors = validate_envelope(env, require_hash=True)
    if errors:
        return None, errors
    return env, []


def _next_negative_seq(conn: sqlite3.Connection) -> int:
    a = int(conn.execute("SELECT COALESCE(MAX(last_seq), 0) AS n FROM negative_results").fetchone()["n"] or 0)
    b = int(conn.execute("SELECT COALESCE(MAX(last_seq), 0) AS n FROM state_objects").fetchone()["n"] or 0)
    return max(a, b) + 1


def apply_negative_result(
    conn: sqlite3.Connection,
    obj: dict[str, Any],
    *,
    action: str,
    event_id: str,
    seq: int,
    expected_revision: int | None = None,
) -> int:
    errors = validate_negative_result(obj)
    if errors:
        raise StateError("invalid_negative_result:" + ",".join(errors))
    nid = str(obj["negative_id"])
    existing = conn.execute("SELECT revision FROM negative_results WHERE negative_id=?", (nid,)).fetchone()
    if action == "create":
        if existing:
            raise StateError(f"negative_exists:{nid}")
        revision = 1
    elif action == "update":
        if not existing:
            raise StateError(f"negative_missing:{nid}")
        revision = int(existing["revision"]) + 1
    else:
        raise StateError(f"bad_action:{action}")
    if expected_revision is not None and int(expected_revision) != revision:
        raise StateError(f"revision_conflict:{nid}:expected={expected_revision}:actual={revision}")
    data = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    conn.execute(
        """
        INSERT INTO negative_results(
            negative_id, challenge_id, method, target, identity, path, boot_id,
            result, confidence, condition_json, evidence_refs_json, attempt_count,
            created_at, expires_at, decay_policy, retry_policy, revision,
            last_event_id, last_seq, data_json
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(negative_id) DO UPDATE SET
            challenge_id=excluded.challenge_id, method=excluded.method,
            target=excluded.target, identity=excluded.identity, path=excluded.path,
            boot_id=excluded.boot_id, result=excluded.result, confidence=excluded.confidence,
            condition_json=excluded.condition_json, evidence_refs_json=excluded.evidence_refs_json,
            attempt_count=excluded.attempt_count, created_at=excluded.created_at,
            expires_at=excluded.expires_at, decay_policy=excluded.decay_policy,
            retry_policy=excluded.retry_policy, revision=excluded.revision,
            last_event_id=excluded.last_event_id, last_seq=excluded.last_seq,
            data_json=excluded.data_json
        """,
        (
            nid, str(obj.get("challenge_id") or ""), str(obj.get("method") or ""),
            str(obj.get("target") or ""), str(obj.get("identity") or ""),
            str(obj.get("path") or ""), str(obj.get("boot_id") or ""),
            str(obj.get("result") or ""), str(obj.get("confidence") or ""),
            json.dumps(obj.get("condition") or {}, ensure_ascii=False, sort_keys=True),
            json.dumps(obj.get("evidence_refs") or [], ensure_ascii=False),
            int(obj.get("attempt_count") or 1), str(obj.get("created_at") or ""),
            obj.get("expires_at"), str(obj.get("decay_policy") or ""),
            str(obj.get("retry_policy") or ""), revision, event_id, int(seq), data,
        ),
    )
    return revision


class StateStore:
    def __init__(self, work_dir: str | os.PathLike | None = None, db_path: str | os.PathLike | None = None):
        self.work = Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")
        default_db = os.environ.get("TBENCH_STATE_DB") or os.environ.get("TBENCH_ORCH_DB") or str(self.work / "orchestrator.db")
        self.db_path = Path(db_path or default_db)
        self.events_path = self.work / "telemetry" / "events.jsonl"

    def connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=8000")
        self._ensure_schema(conn)
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS state_schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL,
                note TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS state_objects (
                object_id TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL,
                object_type TEXT NOT NULL,
                status TEXT NOT NULL,
                challenge_id TEXT,
                boot_id TEXT,
                run_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                revision INTEGER NOT NULL,
                source_actor TEXT,
                source_kind TEXT,
                content_hash TEXT NOT NULL,
                object_json TEXT NOT NULL,
                last_event_id TEXT NOT NULL,
                last_seq INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_state_objects_query
                ON state_objects(challenge_id, object_type, status);
            CREATE TABLE IF NOT EXISTS state_object_history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                object_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                action TEXT NOT NULL,
                event_id TEXT NOT NULL,
                ts REAL NOT NULL,
                data_json TEXT NOT NULL,
                UNIQUE(object_id, revision)
            );
            CREATE INDEX IF NOT EXISTS idx_state_history_object
                ON state_object_history(object_id, revision);
            CREATE TABLE IF NOT EXISTS state_projection_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS coverage_nodes (
                object_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                node_type TEXT NOT NULL,
                coverage_state TEXT NOT NULL,
                goal_id TEXT,
                flag_index INTEGER,
                boot_id TEXT,
                content_hash TEXT,
                revision INTEGER,
                updated_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_coverage_nodes_query
                ON coverage_nodes(challenge_id, node_type, coverage_state);
            CREATE TABLE IF NOT EXISTS coverage_edges (
                src_id TEXT NOT NULL,
                dst_id TEXT NOT NULL,
                relation TEXT NOT NULL,
                challenge_id TEXT,
                PRIMARY KEY (src_id, dst_id, relation)
            );
            CREATE INDEX IF NOT EXISTS idx_coverage_edges_src ON coverage_edges(src_id);
            CREATE INDEX IF NOT EXISTS idx_coverage_edges_dst ON coverage_edges(dst_id);
            CREATE TABLE IF NOT EXISTS negative_results (
                negative_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                method TEXT NOT NULL,
                target TEXT,
                identity TEXT,
                path TEXT,
                boot_id TEXT,
                result TEXT,
                confidence TEXT,
                condition_json TEXT,
                evidence_refs_json TEXT,
                attempt_count INTEGER,
                created_at TEXT,
                expires_at TEXT,
                decay_policy TEXT,
                retry_policy TEXT,
                revision INTEGER NOT NULL,
                last_event_id TEXT NOT NULL,
                last_seq INTEGER NOT NULL,
                data_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_negative_results_query
                ON negative_results(challenge_id, method, boot_id);
            """
        )
        conn.execute(
            "INSERT OR IGNORE INTO state_schema_migrations(version, applied_at, note) VALUES(1, ?, ?)",
            (_now_iso(), "state envelope v1 + SQLite projection"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO state_schema_migrations(version, applied_at, note) VALUES(2, ?, ?)",
            (_now_iso(), "coverage DAG adjacency projection"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO state_schema_migrations(version, applied_at, note) VALUES(3, ?, ?)",
            (_now_iso(), "scoped NegativeResult projection"),
        )
        conn.commit()

    def _append_log_event(self, action: str, revision: int, env: dict[str, Any]) -> str:
        info = _telemetry.ensure_run(self.work)
        event_id = _telemetry._new_event_id()
        event = {
            "schema_version": 1,
            "event_id": event_id,
            "timestamp": _telemetry._utc_now(),
            "run_id": str(info.get("run_id") or ""),
            "challenge_id": env.get("challenge_id") or None,
            "boot_id": env.get("boot_id") or None,
            "actor": str((env.get("source") or {}).get("actor") or "state_store"),
            "event_type": "state_object_appended",
            "object_refs": [env["object_id"]],
            "payload": {"action": action, "revision": revision, "object": env},
            "config_hash": str(info.get("config_hash") or ""),
        }
        written = _telemetry.append_prebuilt_event(event, work_dir=self.work)
        return str((written or {}).get("event_id") or event_id)

    def _next_seq(self, conn: sqlite3.Connection) -> int:
        a = int(conn.execute("SELECT COALESCE(MAX(last_seq), 0) AS n FROM state_objects").fetchone()["n"] or 0)
        b = int(conn.execute("SELECT COALESCE(MAX(last_seq), 0) AS n FROM negative_results").fetchone()["n"] or 0)
        return max(a, b) + 1

    def _apply_envelope(
        self,
        conn: sqlite3.Connection,
        env: dict[str, Any],
        *,
        action: str,
        event_id: str,
        ts_epoch: float,
        seq: int,
        expected_revision: int | None = None,
    ) -> int:
        oid = env["object_id"]
        existing = conn.execute(
            "SELECT revision, content_hash, object_json FROM state_objects WHERE object_id=?",
            (oid,),
        ).fetchone()
        if action == "create":
            if existing:
                raise StateError(f"object_exists:{oid}")
            revision = 1
        elif action in ("update", "retract"):
            if not existing:
                raise StateError(f"object_missing:{oid}")
            revision = int(existing["revision"]) + 1
            if env.get("integrity", {}).get("parent_hash") and env["integrity"]["parent_hash"] != existing["content_hash"]:
                raise StateError(f"parent_hash_mismatch:{oid}")
        else:
            raise StateError(f"bad_action:{action}")
        if expected_revision is not None and int(expected_revision) != revision:
            raise StateError(f"revision_conflict:{oid}:expected={expected_revision}:actual={revision}")
        data = json.dumps(env, ensure_ascii=False, separators=(",", ":"))
        conn.execute(
            """
            INSERT INTO state_objects(
                object_id, schema_version, object_type, status, challenge_id, boot_id,
                run_id, created_at, updated_at, revision, source_actor, source_kind,
                content_hash, object_json, last_event_id, last_seq
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(object_id) DO UPDATE SET
                schema_version=excluded.schema_version,
                object_type=excluded.object_type,
                status=excluded.status,
                challenge_id=excluded.challenge_id,
                boot_id=excluded.boot_id,
                run_id=excluded.run_id,
                created_at=excluded.created_at,
                updated_at=excluded.updated_at,
                revision=excluded.revision,
                source_actor=excluded.source_actor,
                source_kind=excluded.source_kind,
                content_hash=excluded.content_hash,
                object_json=excluded.object_json,
                last_event_id=excluded.last_event_id,
                last_seq=excluded.last_seq
            """,
            (
                oid, int(env["schema_version"]), env["object_type"], env["status"],
                env.get("challenge_id") or "", env.get("boot_id") or "", env.get("run_id") or "",
                env["created_at"], env.get("updated_at") or env["created_at"], revision,
                str((env.get("source") or {}).get("actor") or ""),
                str((env.get("source") or {}).get("kind") or ""),
                env["integrity"]["content_hash"], data, event_id, int(seq),
            ),
        )
        conn.execute(
            "INSERT INTO state_object_history(object_id, revision, action, event_id, ts, data_json) VALUES(?,?,?,?,?,?)",
            (oid, revision, action, event_id, float(ts_epoch), data),
        )
        if env.get("object_type") == "coverage":
            payload = env.get("payload") if isinstance(env.get("payload"), dict) else {}
            fi = payload.get("flag_index")
            flag_index = int(fi) if isinstance(fi, (int, float)) and not isinstance(fi, bool) else None
            conn.execute(
                """
                INSERT INTO coverage_nodes(
                    object_id, challenge_id, node_type, coverage_state, goal_id,
                    flag_index, boot_id, content_hash, revision, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(object_id) DO UPDATE SET
                    challenge_id=excluded.challenge_id, node_type=excluded.node_type,
                    coverage_state=excluded.coverage_state, goal_id=excluded.goal_id,
                    flag_index=excluded.flag_index, boot_id=excluded.boot_id,
                    content_hash=excluded.content_hash, revision=excluded.revision,
                    updated_at=excluded.updated_at
                """,
                (
                    oid, env.get("challenge_id") or "", str(payload.get("node_type") or "unknown"),
                    str(payload.get("coverage_state") or "unknown"), str(payload.get("goal_id") or ""),
                    flag_index, env.get("boot_id") or "", env["integrity"]["content_hash"], revision,
                    env.get("updated_at") or env.get("created_at") or "",
                ),
            )
            conn.execute("DELETE FROM coverage_edges WHERE src_id=?", (oid,))
            for rel in env.get("relations") or []:
                if isinstance(rel, dict) and isinstance(rel.get("relation"), str) and isinstance(rel.get("target_id"), str):
                    conn.execute(
                        "INSERT OR IGNORE INTO coverage_edges(src_id, dst_id, relation, challenge_id) VALUES(?,?,?,?)",
                        (oid, rel["target_id"], rel["relation"], env.get("challenge_id") or ""),
                    )
        return revision

    def append_object(
        self,
        raw: dict[str, Any],
        *,
        action: str = "auto",
        expected_revision: int | None = None,
        default_challenge: str = "",
        default_boot: str = "",
        default_source: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        conn = self.connect()
        try:
            oid = str(raw.get("object_id") or "") if isinstance(raw, dict) else ""
            existing = None
            if oid:
                existing = conn.execute(
                    "SELECT revision, content_hash, object_json, created_at FROM state_objects WHERE object_id=?",
                    (oid,),
                ).fetchone()
            act = str(action or "auto").lower()
            if act == "auto":
                act = "create" if existing is None else "update"
            if act not in ("create", "update", "retract"):
                return {"ok": False, "error": f"bad_action:{act}"}
            if act == "create" and existing:
                return {"ok": False, "error": f"object_exists:{oid}"}
            if act in ("update", "retract") and not existing:
                return {"ok": False, "error": f"object_missing:{oid}"}
            obj = copy.deepcopy(raw)
            old_obj: dict[str, Any] = {}
            if act in ("update", "retract") and existing is not None:
                try:
                    old_obj = json.loads(existing["object_json"])
                except Exception:
                    old_obj = {}
                if not obj.get("created_at"):
                    obj["created_at"] = old_obj.get("created_at") or existing["created_at"]
                if act == "retract":
                    obj["status"] = "retracted"
                    obj["updated_at"] = _now_iso()
                integrity = dict(obj.get("integrity")) if isinstance(obj.get("integrity"), dict) else {}
                # Callers may pass the last projection back; old content_hash is not the new hash.
                integrity.pop("content_hash", None)
                if not integrity.get("parent_hash"):
                    integrity["parent_hash"] = existing["content_hash"]
                obj["integrity"] = integrity
            env, errors = normalize_envelope(
                obj, work=self.work, default_challenge=default_challenge,
                default_boot=default_boot, default_source=default_source,
            )
            if errors or env is None:
                return {"ok": False, "error": "invalid_envelope", "errors": errors}
            policy_errors = _fact_policy_errors(env, old_obj if old_obj else None)
            if policy_errors:
                return {"ok": False, "error": "fact_policy_violation", "errors": policy_errors}
            new_revision = (int(existing["revision"]) + 1) if existing is not None else 1
            # Public expected_revision is optimistic-concurrency guard on the CURRENT revision.
            if expected_revision is not None:
                current_rev = int(existing["revision"]) if existing is not None else 0
                if int(expected_revision) != current_rev:
                    return {"ok": False, "error": f"revision_conflict:expected_current={expected_revision}:actual_current={current_rev}"}
            seq = self._next_seq(conn)
            event_id = self._append_log_event(act, new_revision, env)
            revision = self._apply_envelope(
                conn, env, action=act, event_id=event_id, ts_epoch=time.time(),
                seq=seq, expected_revision=new_revision,
            )
            conn.execute(
                "INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('last_event_id',?)", (event_id,)
            )
            conn.execute(
                "INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('last_updated_at',?)", (_now_iso(),)
            )
            conn.commit()
            return {
                "ok": True, "action": act, "object_id": env["object_id"],
                "revision": revision, "event_id": event_id,
                "content_hash": env["integrity"]["content_hash"],
            }
        except StateError as exc:
            conn.rollback()
            return {"ok": False, "error": str(exc)}
        except Exception as exc:
            conn.rollback()
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        finally:
            conn.close()

    def rebuild(self, *, db_path: str | os.PathLike | None = None) -> dict[str, Any]:
        old_db = self.db_path
        if db_path is not None:
            self.db_path = Path(db_path)
        conn = self.connect()
        summary: dict[str, Any] = {
            "ok": True, "db": str(self.db_path), "events_path": str(self.events_path),
            "state_events": 0, "objects": 0, "history": 0,
            "duplicates_skipped": 0, "bad_lines": [], "errors": [], "ignored_events": 0,
        }
        try:
            conn.execute("BEGIN")
            conn.execute("DELETE FROM state_objects")
            conn.execute("DELETE FROM state_object_history")
            conn.execute("DELETE FROM state_projection_meta")
            conn.execute("DELETE FROM coverage_nodes")
            conn.execute("DELETE FROM coverage_edges")
            conn.execute("DELETE FROM negative_results")
            if not self.events_path.exists():
                conn.commit()
                return summary
            seen_event_ids: set[str] = set()
            state_seq = 0
            lines = self.events_path.read_text(encoding="utf-8", errors="replace").splitlines()
            for line_no, raw in enumerate(lines, 1):
                if not raw.strip():
                    continue
                try:
                    event = json.loads(raw)
                except Exception:
                    summary["bad_lines"].append(line_no)
                    continue
                if not isinstance(event, dict):
                    summary["bad_lines"].append(line_no)
                    continue
                et = event.get("event_type")
                if et not in ("state_object_appended", "negative_result_appended"):
                    summary["ignored_events"] += 1
                    continue
                eid = str(event.get("event_id") or "")
                if eid in seen_event_ids:
                    summary["duplicates_skipped"] += 1
                    continue
                seen_event_ids.add(eid)
                payload = event.get("payload")
                if not isinstance(payload, dict):
                    summary["errors"].append({"line": line_no, "error": "payload_not_object"})
                    continue
                if et == "negative_result_appended":
                    nobj = payload.get("object")
                    naction = str(payload.get("action") or "update")
                    if not isinstance(nobj, dict):
                        summary["errors"].append({"line": line_no, "error": "negative_not_object"})
                        continue
                    nerr = validate_negative_result(nobj)
                    if nerr:
                        summary["errors"].append({"line": line_no, "error": "invalid_negative_result", "details": nerr})
                        continue
                    nexist = conn.execute("SELECT revision FROM negative_results WHERE negative_id=?", (str(nobj.get("negative_id")),)).fetchone()
                    if naction == "create":
                        if nexist:
                            summary["errors"].append({"line": line_no, "error": "duplicate_negative_create"})
                            continue
                        nwant = 1
                    elif naction == "update":
                        if not nexist:
                            summary["errors"].append({"line": line_no, "error": "negative_update_missing"})
                            continue
                        nwant = int(nexist["revision"]) + 1
                    else:
                        summary["errors"].append({"line": line_no, "error": f"bad_action:{naction}"})
                        continue
                    nrec = payload.get("revision")
                    if nrec is not None and int(nrec) != nwant:
                        summary["errors"].append({"line": line_no, "error": f"negative_revision_mismatch:recorded={nrec}:expected={nwant}"})
                        continue
                    try:
                        apply_negative_result(conn, nobj, action=naction, event_id=eid,
                                              seq=_next_negative_seq(conn), expected_revision=nwant)
                        summary["negative_results"] = int(conn.execute("SELECT COUNT(*) FROM negative_results").fetchone()[0])
                    except Exception as exc:
                        summary["errors"].append({"line": line_no, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                env = payload.get("object")
                action = str(payload.get("action") or "update")
                errors = validate_envelope(env, require_hash=True)
                if errors:
                    summary["errors"].append({"line": line_no, "error": "invalid_envelope", "details": errors})
                    continue
                want_rev = 1
                existing = conn.execute(
                    "SELECT revision FROM state_objects WHERE object_id=?",
                    (str(env.get("object_id")),),
                ).fetchone()
                if action == "create":
                    if existing:
                        summary["errors"].append({"line": line_no, "error": "duplicate_create"})
                        continue
                    want_rev = 1
                elif action in ("update", "retract"):
                    if not existing:
                        summary["errors"].append({"line": line_no, "error": "update_missing_object"})
                        continue
                    want_rev = int(existing["revision"]) + 1
                else:
                    summary["errors"].append({"line": line_no, "error": f"bad_action:{action}"})
                    continue
                recorded_rev = payload.get("revision")
                if recorded_rev is not None and int(recorded_rev) != want_rev:
                    summary["errors"].append({"line": line_no, "error": f"revision_mismatch:recorded={recorded_rev}:expected={want_rev}"})
                    continue
                state_seq += 1
                try:
                    rev = self._apply_envelope(
                        conn, env, action=action, event_id=eid,
                        ts_epoch=_epoch(event.get("timestamp")), seq=state_seq,
                        expected_revision=want_rev,
                    )
                except Exception as exc:
                    summary["errors"].append({"line": line_no, "error": f"{type(exc).__name__}: {exc}"})
                    continue
                summary["state_events"] += 1
                summary["objects"] = int(conn.execute("SELECT COUNT(*) FROM state_objects").fetchone()[0])
                summary["history"] = int(conn.execute("SELECT COUNT(*) FROM state_object_history").fetchone()[0])
                conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('last_event_id',?)", (eid,))
                conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('last_event_ts',?)", (str(event.get("timestamp") or ""),))
            conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('event_count',?)", (str(summary["state_events"]),))
            conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('object_count',?)", (str(summary["objects"]),))
            conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('last_seq',?)", (str(state_seq),))
            conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('rebuilt_at',?)", (_now_iso(),))
            summary["objects"] = int(conn.execute("SELECT COUNT(*) FROM state_objects").fetchone()[0])
            summary["history"] = int(conn.execute("SELECT COUNT(*) FROM state_object_history").fetchone()[0])
            summary["coverage_nodes"] = int(conn.execute("SELECT COUNT(*) FROM coverage_nodes").fetchone()[0])
            summary["coverage_edges"] = int(conn.execute("SELECT COUNT(*) FROM coverage_edges").fetchone()[0])
            summary["negative_results"] = int(conn.execute("SELECT COUNT(*) FROM negative_results").fetchone()[0])
            summary["ok"] = not (summary["bad_lines"] or summary["errors"])
            conn.commit()
            return summary
        except Exception as exc:
            conn.rollback()
            return {**summary, "ok": False, "errors": summary["errors"] + [{"error": f"{type(exc).__name__}: {exc}"}]}
        finally:
            conn.close()
            if db_path is not None:
                self.db_path = old_db

    def promote_fact(
        self,
        fact_id: str,
        target_status: str,
        *,
        evidence_refs: list[str] | None = None,
        verification_method: str = "",
        verified_by: str = "",
    ) -> dict[str, Any]:
        obj = self.get_object(fact_id)
        if obj is None:
            return {"ok": False, "error": f"fact_missing:{fact_id}"}
        if obj.get("object_type") != "fact":
            return {"ok": False, "error": f"not_fact:{fact_id}"}
        old_status = str(obj.get("status") or "")
        new_obj = copy.deepcopy(obj)
        new_obj["status"] = str(target_status)
        new_obj["updated_at"] = _now_iso()
        if evidence_refs:
            merged = list(new_obj.get("evidence_refs") or [])
            for ref in evidence_refs:
                if ref not in merged:
                    merged.append(ref)
            new_obj["evidence_refs"] = merged
        payload = dict(new_obj.get("payload") or {})
        if verification_method:
            payload["verification_method"] = verification_method
        if verified_by:
            payload["verified_by"] = verified_by
        payload["verification_count"] = int(payload.get("verification_count") or 0) + (1 if target_status in ("confirmed", "verified") else 0)
        new_obj["payload"] = payload
        new_obj.pop("integrity", None)
        current = self._current_revision(fact_id)
        res = self.append_object(new_obj, action="update", expected_revision=current)
        if res.get("ok"):
            res["previous_status"] = old_status
            res["new_status"] = str(target_status)
        return res

    def _current_revision(self, object_id: str) -> int | None:
        conn = self.connect()
        try:
            row = conn.execute("SELECT revision FROM state_objects WHERE object_id=?", (object_id,)).fetchone()
            return int(row["revision"]) if row else None
        finally:
            conn.close()

    def get_object(self, object_id: str) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute("SELECT object_json FROM state_objects WHERE object_id=?", (object_id,)).fetchone()
            if not row:
                return None
            return json.loads(row["object_json"])
        finally:
            conn.close()

    def list_objects(self, challenge_id: str | None = None, object_type: str | None = None) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            sql = "SELECT object_json FROM state_objects"
            clauses: list[str] = []
            params: list[Any] = []
            if challenge_id:
                clauses.append("challenge_id=?")
                params.append(challenge_id)
            if object_type:
                clauses.append("object_type=?")
                params.append(object_type)
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY challenge_id, object_type, object_id"
            rows = conn.execute(sql, params).fetchall()
            return [json.loads(r["object_json"]) for r in rows]
        finally:
            conn.close()

    def status(self) -> dict[str, Any]:
        conn = self.connect()
        try:
            total = int(conn.execute("SELECT COUNT(*) FROM state_objects").fetchone()[0])
            hist = int(conn.execute("SELECT COUNT(*) FROM state_object_history").fetchone()[0])
            by_type = {}
            for r in conn.execute("SELECT object_type, COUNT(*) AS n FROM state_objects GROUP BY object_type ORDER BY object_type"):
                by_type[r["object_type"]] = int(r["n"])
            by_status = {}
            for r in conn.execute("SELECT object_type, status, COUNT(*) AS n FROM state_objects GROUP BY object_type, status ORDER BY object_type, status"):
                by_status.setdefault(r["object_type"], {})[r["status"]] = int(r["n"])
            challenges = [r[0] for r in conn.execute("SELECT DISTINCT challenge_id FROM state_objects ORDER BY challenge_id")]
            meta = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM state_projection_meta")}
            migrations = [{"version": int(r["version"]), "applied_at": r["applied_at"], "note": r["note"]}
                          for r in conn.execute("SELECT version, applied_at, note FROM state_schema_migrations ORDER BY version")]
            cov_nodes = int(conn.execute("SELECT COUNT(*) FROM coverage_nodes").fetchone()[0])
            cov_edges = int(conn.execute("SELECT COUNT(*) FROM coverage_edges").fetchone()[0])
            negs = int(conn.execute("SELECT COUNT(*) FROM negative_results").fetchone()[0])
            return {
                "ok": True, "db": str(self.db_path), "events_path": str(self.events_path),
                "objects": total, "history": hist, "by_type": by_type, "by_status": by_status,
                "coverage_nodes": cov_nodes, "coverage_edges": cov_edges, "negative_results": negs,
                "challenges": challenges, "meta": meta, "migrations": migrations,
            }
        finally:
            conn.close()

    def verify(self) -> dict[str, Any]:
        log = _telemetry._validate_work(self.work, strict=False)
        conn = self.connect()
        try:
            db_objects = {r["object_id"]: json.loads(r["object_json"])
                          for r in conn.execute("SELECT object_id, object_json FROM state_objects")}
            db_cov_nodes = [tuple(r) for r in conn.execute("SELECT object_id, challenge_id, node_type, coverage_state, goal_id, flag_index, boot_id, content_hash, revision FROM coverage_nodes ORDER BY object_id")]
            db_cov_edges = [tuple(r) for r in conn.execute("SELECT src_id, dst_id, relation, challenge_id FROM coverage_edges ORDER BY src_id, dst_id, relation")]
            db_neg = [tuple(r) for r in conn.execute("SELECT negative_id, challenge_id, method, target, identity, path, boot_id, result, confidence, attempt_count, revision, data_json FROM negative_results ORDER BY negative_id")]
        finally:
            conn.close()
        errors: list[Any] = []
        if not log.get("ok", False):
            errors.append({"kind": "event_log", "detail": {k: log.get(k) for k in ("bad_lines", "errors", "duplicate_event_ids", "missing_required")}})
        # Rebuild into a fresh in-memory-like temp DB and compare content hashes.
        tmp_db = self.work / "telemetry" / f".verify-{os.getpid()}.db"
        try:
            rebuilt = self.rebuild(db_path=tmp_db)
            if not rebuilt.get("ok"):
                errors.append({"kind": "rebuild", "detail": rebuilt.get("errors")})
            conn2 = sqlite3.connect(str(tmp_db))
            conn2.row_factory = sqlite3.Row
            try:
                rb = {r["object_id"]: json.loads(r["object_json"]) for r in conn2.execute("SELECT object_id, object_json FROM state_objects")}
                rb_cov_nodes = [tuple(r) for r in conn2.execute("SELECT object_id, challenge_id, node_type, coverage_state, goal_id, flag_index, boot_id, content_hash, revision FROM coverage_nodes ORDER BY object_id")]
                rb_cov_edges = [tuple(r) for r in conn2.execute("SELECT src_id, dst_id, relation, challenge_id FROM coverage_edges ORDER BY src_id, dst_id, relation")]
                rb_neg = [tuple(r) for r in conn2.execute("SELECT negative_id, challenge_id, method, target, identity, path, boot_id, result, confidence, attempt_count, revision, data_json FROM negative_results ORDER BY negative_id")]
            finally:
                conn2.close()
            if rb != db_objects:
                errors.append({"kind": "projection_mismatch", "db_count": len(db_objects), "rebuilt_count": len(rb)})
            if rb_cov_nodes != db_cov_nodes or rb_cov_edges != db_cov_edges:
                errors.append({"kind": "coverage_projection_mismatch", "nodes": [len(db_cov_nodes), len(rb_cov_nodes)], "edges": [len(db_cov_edges), len(rb_cov_edges)]})
            if rb_neg != db_neg:
                errors.append({"kind": "negative_projection_mismatch", "db_count": len(db_neg), "rebuilt_count": len(rb_neg)})
        finally:
            for suffix in ("", "-wal", "-shm"):
                try:
                    Path(str(tmp_db) + suffix).unlink(missing_ok=True)
                except Exception:
                    pass
        return {"ok": not errors, "errors": errors, "objects": len(db_objects), "log_ok": log.get("ok"), "log_total": log.get("total")}


def _load_stdin_json() -> Any:
    raw = sys.stdin.read()
    if not raw.strip():
        raise StateError("empty stdin JSON")
    return json.loads(raw)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Palingenesis Phase-1 State Store")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("append")
    a.add_argument("--work", default=None)
    a.add_argument("--db", default=None)
    a.add_argument("--action", default="auto")
    a.add_argument("--expected-revision", type=int, default=None)
    a.add_argument("--challenge", default="")
    a.add_argument("--boot", default="")
    a.add_argument("--actor", default="")
    a.add_argument("--kind", default="state_store")

    r = sub.add_parser("rebuild")
    r.add_argument("--work", default=None)
    r.add_argument("--db", default=None)

    s = sub.add_parser("status")
    s.add_argument("--work", default=None)
    s.add_argument("--db", default=None)

    g = sub.add_parser("get")
    g.add_argument("--work", default=None)
    g.add_argument("--db", default=None)
    g.add_argument("--id", required=True)

    l = sub.add_parser("list")
    l.add_argument("--work", default=None)
    l.add_argument("--db", default=None)
    l.add_argument("--challenge", default=None)
    l.add_argument("--type", dest="otype", default=None)

    v = sub.add_parser("verify")
    v.add_argument("--work", default=None)
    v.add_argument("--db", default=None)

    p = sub.add_parser("promote")
    p.add_argument("--work", default=None)
    p.add_argument("--db", default=None)
    p.add_argument("--id", required=True)
    p.add_argument("--status", required=True)
    p.add_argument("--evidence-ref", action="append", default=[])
    p.add_argument("--verification-method", default="")
    p.add_argument("--verified-by", default="")

    args = ap.parse_args(argv)
    store = StateStore(work_dir=getattr(args, "work", None), db_path=getattr(args, "db", None))
    if args.cmd == "append":
        try:
            raw = _load_stdin_json()
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"invalid JSON: {exc}"}, ensure_ascii=False))
            return 1
        if isinstance(raw, dict) and isinstance(raw.get("object"), dict):
            action = raw.get("action", args.action)
            expected = raw.get("expected_revision", args.expected_revision)
            raw = raw["object"]
        else:
            action = args.action
            expected = args.expected_revision
        src = {"actor": args.actor, "kind": args.kind} if args.actor else None
        out = store.append_object(
            raw, action=action, expected_revision=expected,
            default_challenge=args.challenge, default_boot=args.boot,
            default_source=src,
        )
        print(json.dumps(out, ensure_ascii=False))
        return 0 if out.get("ok") else 1
    if args.cmd == "rebuild":
        out = store.rebuild()
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    if args.cmd == "status":
        print(json.dumps(store.status(), ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "get":
        obj = store.get_object(args.id)
        if obj is None:
            print(json.dumps({"ok": False, "error": "not_found"}, ensure_ascii=False))
            return 1
        print(json.dumps({"ok": True, "object": obj}, ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "list":
        objs = store.list_objects(challenge_id=args.challenge, object_type=args.otype)
        print(json.dumps({"ok": True, "count": len(objs), "objects": objs}, ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "verify":
        out = store.verify()
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    if args.cmd == "promote":
        out = store.promote_fact(
            args.id, args.status, evidence_refs=args.evidence_ref,
            verification_method=args.verification_method, verified_by=args.verified_by,
        )
        print(json.dumps(out, ensure_ascii=False))
        return 0 if out.get("ok") else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
