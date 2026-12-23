#!/usr/bin/env python3
"""Phase-2 independent verifier + commit governance state machine (default OFF).

Design:
  * Candidate grading L0/L1/L2/L3 (source / boot freshness / evidence).
  * Independent verification statuses: VERIFIED / PARTIAL / UNVERIFIED /
    CONTRADICTED / FAILED / BLOCKED.
  * Commit state machine: CANDIDATE -> VALIDATING -> READY/REJECTED ->
    SUBMITTING -> ACCEPTED/WRONG/DUPLICATE/UNKNOWN_RESULT.
  * Ledger compatible with work/sub.py & submit_guard.py (flag_sha16, wrong cap,
    state=available); extends duplicate/state checks safely for multi-flag tasks.
  * Silent auto-start is opt-in (`AUTO_START_BEFORE_SUBMIT=0` default); if enabled,
    before/after BOOT are recorded and stale candidates are never auto-upgraded.
  * This module never performs a live platform HTTP submit; the caller injects a
    transport (tests/mock) so platform guard policy stays centralized.

CLI (offline only):
  python3 bin/verifier_commit.py classify --candidate FILE|-
  python3 bin/verifier_commit.py verify --candidate FILE|- --current-boot B ...
  python3 bin/verifier_commit.py policy-check --candidate FILE|- --state FILE|-
  python3 bin/verifier_commit.py ledger-status [--code CODE]
"""
from __future__ import annotations

import argparse
import copy
import datetime as _dt
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import uuid
from pathlib import Path
from typing import Any

_BIN_DIR = Path(__file__).resolve().parent
if str(_BIN_DIR) not in sys.path:
    sys.path.insert(0, str(_BIN_DIR))
import state_store as _state  # noqa: E402
import telemetry as _telemetry  # noqa: E402

VERIFY_STATUSES = ("VERIFIED", "PARTIAL", "UNVERIFIED", "CONTRADICTED", "FAILED", "BLOCKED")
COMMIT_STATES = (
    "CANDIDATE", "VALIDATING", "READY", "REJECTED", "SUBMITTING",
    "ACCEPTED", "WRONG", "DUPLICATE", "UNKNOWN_RESULT",
)
L0_SOURCES = {"main_direct", "main"}
L1_SOURCES = {"worker", "exploit", "recon", "verifier", "veteran", "lead", "solver"}
L2_SOURCES = {"triage", "cached", "legacy_triage", "old_boot", "cross_boot", "family_intel", "archive", "family"}
L3_SOURCES = {"unknown", "untrusted", "external", "conflict", ""}
FLAG_LIKE_RE = re.compile(r"\b(?:flag|ctf|dasctf|ctf2|tsec|tcyb)\{[^}\s]{1,512}\}", re.I)


class TransportTimeout(Exception):
    pass


class TransportError(Exception):
    def __init__(self, message: str, *, status: int | None = None):
        super().__init__(message)
        self.status = status


def _now_iso() -> str:
    return _state._now_iso()


def _now_epoch() -> float:
    return time.time()


def sha16(flag: str) -> str:
    return hashlib.sha256(str(flag).strip().encode("utf-8")).hexdigest()[:16]


def _redact_obj(obj: Any) -> Any:
    return _telemetry.sanitize(obj)


class IndependentVerifier:
    """Deterministic verification over candidate evidence records (no model calls)."""

    def verify(self, candidate: dict[str, Any], *, current_boot: str, current_target: str = "") -> dict[str, Any]:
        cl = candidate or {}
        code = str(cl.get("challenge_id") or cl.get("code") or "")
        verification_id = str(cl.get("verification_id") or f"verify-{uuid.uuid4().hex[:16]}")
        target_id = str(cl.get("candidate_id") or cl.get("idempotency_key") or code or "candidate")
        limitations: list[str] = []
        if not current_boot:
            limitations.append("no_current_boot")
        raw_evidence = cl.get("evidence")
        evidence: list[dict[str, Any]] = []
        if isinstance(raw_evidence, list):
            for e in raw_evidence:
                if isinstance(e, dict):
                    evidence.append(e)
                elif isinstance(e, str):
                    evidence.append({"evidence_id": e, "reference_only": True})
        elif isinstance(raw_evidence, dict):
            evidence.append(copy.deepcopy(raw_evidence))
        # Optional evidence_refs without details are references only, not fresh proof.
        refs = cl.get("evidence_refs")
        if isinstance(refs, list):
            for r in refs:
                if isinstance(r, str) and r:
                    if not any(str(e.get("raw_ref") or e.get("evidence_id") or e.get("id") or "") == r for e in evidence):
                        evidence.append({"evidence_id": r, "raw_ref": r, "reference_only": True})
        # Explicit contradiction/failure/blocked markers.
        if cl.get("conflict") or cl.get("contradicting_evidence"):
            limitations.append("contradicting_evidence")
            return self._result(verification_id, target_id, "CONTRADICTED", cl, code, current_boot, current_target, [], limitations)
        for e in evidence:
            if e.get("contradicts") is True or str(e.get("status") or "").lower() in ("contradicted", "conflict"):
                limitations.append("contradicting_evidence")
                return self._result(verification_id, target_id, "CONTRADICTED", cl, code, current_boot, current_target, evidence, limitations)
        if cl.get("verification_failed") is True or cl.get("verification_status") == "FAILED":
            limitations.append("verification_failed")
            return self._result(verification_id, target_id, "FAILED", cl, code, current_boot, current_target, evidence, limitations)
        if cl.get("blocked") is True:
            limitations.append("blocked_candidate")
            return self._result(verification_id, target_id, "BLOCKED", cl, code, current_boot, current_target, evidence, limitations)

        valid: list[dict[str, Any]] = []
        stale = 0
        missing_ref = 0
        target_bad = 0
        for e in evidence:
            if e.get("reference_only") is True:
                continue
            eff_boot = str(e.get("boot_id") or cl.get("boot_id") or "")
            has_ref = any(str(e.get(k) or "").strip() for k in ("raw_ref", "response_hash", "content_hash", "hash"))
            fresh = bool(current_boot and eff_boot == current_boot)
            eff_target = str(e.get("target") or cl.get("target") or "")
            t_ok = not (current_target and eff_target and eff_target != current_target)
            if not has_ref:
                missing_ref += 1
            if not fresh:
                stale += 1
            if not t_ok:
                target_bad += 1
            if has_ref and fresh and t_ok:
                valid.append(e)
        if missing_ref:
            limitations.append("missing_raw_ref")
        if stale:
            limitations.append("stale_or_missing_boot_evidence")
        if target_bad:
            limitations.append("target_mismatch")
        if cl.get("boot_id") and current_boot and str(cl.get("boot_id")) != current_boot:
            limitations.append("candidate_boot_differs")
        if not valid:
            return self._result(verification_id, target_id, "UNVERIFIED", cl, code, current_boot, current_target, evidence, limitations)

        # Source independence: shared cache/response/source collapses evidence.
        source_keys: set[str] = set()
        for e in valid:
            key = str(e.get("cache_key") or e.get("response_hash") or e.get("content_hash") or e.get("hash") or e.get("raw_ref") or e.get("evidence_id") or e.get("id") or e.get("source_id") or "")
            if key:
                source_keys.add(key)
        if len(source_keys) < 2:
            limitations.append("single_source")
        method = str(cl.get("verification_method") or (cl.get("verification") or {}).get("method") or "")
        verified_by = str(cl.get("verified_by") or (cl.get("verification") or {}).get("verified_by") or "")
        actor = str(cl.get("actor") or cl.get("source_actor") or cl.get("requested_by") or cl.get("source") or "")
        if not verified_by:
            limitations.append("missing_verified_by")
        elif verified_by == actor:
            limitations.append("same_verifier_as_actor")
        verifier_distinct = bool(verified_by and verified_by != actor)
        shared_sources = len(valid) >= 2 and len(source_keys) < 2
        if shared_sources:
            limitations.append("shared_source")
        all_independent_flag = all(e.get("independent") is True for e in valid)
        independent = bool(
            (method and method != "same_worker" and method != "main_direct_observation" and verifier_distinct and not shared_sources)
            or (len(source_keys) >= 2 and all_independent_flag)
        )
        if not independent:
            limitations.append("not_independently_verified")
        status = "VERIFIED" if independent else "PARTIAL"
        res = self._result(verification_id, target_id, status, cl, code, current_boot, current_target, valid, limitations)
        res["independent"] = independent
        res["fresh_evidence_count"] = len(valid)
        res["source_count"] = len(source_keys)
        return res

    def _result(self, verification_id: str, target_id: str, status: str,
                candidate: dict[str, Any], code: str, current_boot: str,
                current_target: str, evidence: list[dict[str, Any]],
                limitations: list[str]) -> dict[str, Any]:
        method = str(candidate.get("verification_method") or (candidate.get("verification") or {}).get("method") or
                     ("main_direct_observation" if str(candidate.get("source") or "") in L0_SOURCES else "unverified"))
        refs = []
        for e in evidence:
            r = e.get("evidence_id") or e.get("raw_ref") or e.get("response_hash") or e.get("content_hash") or e.get("hash")
            if r:
                refs.append(str(r)[:200])
        return {
            "verification_id": verification_id,
            "target_object_id": target_id,
            "status": status,
            "method": method,
            "evidence_refs": sorted(set(refs)),
            "scope": {
                "challenge_id": code,
                "boot_id": current_boot,
                "target": current_target,
            },
            "limitations": sorted(set(limitations)),
            "verified_at": _now_iso(),
        }


def classify_candidate(candidate: dict[str, Any], *, current_boot: str, current_target: str = "") -> dict[str, Any]:
    cl = candidate or {}
    source = str(cl.get("source") or "").strip().lower()
    boot = str(cl.get("boot_id") or "").strip()
    target = str(cl.get("target") or "").strip()
    reasons: list[str] = []
    if cl.get("conflict") or cl.get("untrusted") or source in L3_SOURCES or not source:
        if cl.get("conflict"):
            reasons.append("conflict_marker")
        if source in L3_SOURCES or not source:
            reasons.append("unknown_or_untrusted_source")
        return {"level": "L3", "reasons": reasons, "requires_reverify": True, "blocked": True}
    if source in L2_SOURCES:
        reasons.append("legacy_or_cached_source")
    if not boot:
        reasons.append("missing_boot_id")
    elif current_boot and boot != current_boot:
        reasons.append("boot_mismatch")
    if target and current_target and target != current_target:
        reasons.append("target_mismatch")
    if source in L1_SOURCES and boot == current_boot and not any(r in reasons for r in ("boot_mismatch", "missing_boot_id", "target_mismatch")):
        return {"level": "L1", "reasons": ["worker_fresh_candidate"], "requires_reverify": False, "blocked": False}
    if source in L0_SOURCES and boot == current_boot and not any(r in reasons for r in ("boot_mismatch", "missing_boot_id", "target_mismatch")):
        return {"level": "L0", "reasons": ["main_direct_current_boot"], "requires_reverify": False, "blocked": False}
    if reasons:
        return {"level": "L2", "reasons": sorted(set(reasons)), "requires_reverify": True, "blocked": False}
    if source in L1_SOURCES:
        return {"level": "L1", "reasons": ["worker_fresh_candidate"], "requires_reverify": False, "blocked": False}
    if source in L0_SOURCES:
        return {"level": "L0", "reasons": ["main_direct_current_boot"], "requires_reverify": False, "blocked": False}
    return {"level": "L3", "reasons": ["unclassified_source"], "requires_reverify": True, "blocked": True}


class CommitGateway:
    def __init__(
        self,
        work_dir: str | os.PathLike | None = None,
        db_path: str | os.PathLike | None = None,
        ledger_path: str | os.PathLike | None = None,
        *,
        wrong_cap: int | None = None,
        auto_start: bool | None = None,
        verifier: IndependentVerifier | None = None,
    ):
        self.work = Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")
        default_db = os.environ.get("TBENCH_STATE_DB") or os.environ.get("TBENCH_ORCH_DB") or str(self.work / "orchestrator.db")
        self.db_path = Path(db_path or default_db)
        default_ledger = os.environ.get("TBENCH_COMMIT_LEDGER") or os.environ.get("PI_SUBMIT_LEDGER") or str(self.work / "submissions.jsonl")
        self.ledger_path = Path(ledger_path or default_ledger)
        self.wrong_cap = int(wrong_cap if wrong_cap is not None else (os.environ.get("SUBMIT_MAX_WRONG") or 2))
        if auto_start is None:
            auto_start = str(os.environ.get("AUTO_START_BEFORE_SUBMIT", "0")).strip().lower() in ("1", "true", "on", "yes")
        self.auto_start = bool(auto_start)
        self.verifier = verifier or IndependentVerifier()

    def connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=8000")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS commit_records (
                commit_id TEXT PRIMARY KEY,
                challenge_id TEXT NOT NULL,
                boot_id TEXT,
                target TEXT,
                flag_sha16 TEXT NOT NULL,
                source TEXT,
                candidate_level TEXT,
                state TEXT NOT NULL,
                verification_id TEXT,
                verification_status TEXT,
                idempotency_key TEXT,
                expected_state_version TEXT,
                state_version TEXT,
                reason_code TEXT,
                reason TEXT,
                result_json TEXT,
                boot_before TEXT,
                boot_after TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                ledger_logged INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_commit_records_code ON commit_records(challenge_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_commit_records_idem ON commit_records(idempotency_key);
            CREATE TABLE IF NOT EXISTS commit_history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                commit_id TEXT NOT NULL,
                state TEXT NOT NULL,
                reason_code TEXT,
                reason TEXT,
                ts REAL NOT NULL,
                event_id TEXT
            );
            """
        )
        try:
            conn.execute(
                "INSERT OR IGNORE INTO state_schema_migrations(version, applied_at, note) VALUES(4, ?, ?)",
                (_now_iso(), "verifier + commit governance records"),
            )
        except Exception:
            pass
        conn.commit()
        return conn

    def _append_event(self, event_type: str, payload: dict[str, Any], *, code: str, boot_id: str,
                      actor: str = "commit_gateway", refs: list[str] | None = None) -> str | None:
        try:
            info = _telemetry.ensure_run(self.work)
            eid = _telemetry._new_event_id()
            event = {
                "schema_version": 1,
                "event_id": eid,
                "timestamp": _telemetry._utc_now(),
                "run_id": str(info.get("run_id") or ""),
                "challenge_id": code or None,
                "boot_id": boot_id or None,
                "actor": actor,
                "event_type": event_type,
                "object_refs": list(refs or []),
                "payload": _redact_obj(payload or {}),
                "config_hash": str(info.get("config_hash") or ""),
            }
            written = _telemetry.append_prebuilt_event(event, work_dir=self.work)
            return str((written or {}).get("event_id") or eid)
        except Exception:
            return None

    # ── Ledger (compatible with submit_guard.py / work/sub.py) ──
    def ledger_rows(self) -> list[dict[str, Any]]:
        if not self.ledger_path.exists():
            return []
        rows: list[dict[str, Any]] = []
        try:
            for line in self.ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    o = json.loads(line)
                    if isinstance(o, dict):
                        rows.append(o)
                except Exception:
                    continue
        except Exception:
            pass
        return rows

    def ledger_counters(self, code: str, *, stale_hours: float = 6.0, now: float | None = None) -> dict[str, Any]:
        now = now if now is not None else _now_epoch()
        out: dict[str, Any] = {
            "correct": 0, "wrong": 0, "duplicate": 0, "state_error": 0,
            "wrong_recent": 0, "flags": set(), "last_verdict": "",
        }
        for r in self.ledger_rows():
            if str(r.get("code")) != code:
                continue
            v = str(r.get("verdict") or "")
            out["last_verdict"] = v
            if v == "correct":
                out["correct"] += 1
                if r.get("flag_sha16"):
                    out["flags"].add(str(r["flag_sha16"]))
            elif v == "duplicate":
                out["duplicate"] += 1
                if r.get("flag_sha16"):
                    out["flags"].add(str(r["flag_sha16"]))
            elif v == "wrong":
                out["wrong"] += 1
                if now - float(r.get("ts") or 0) <= stale_hours * 3600:
                    out["wrong_recent"] += 1
            elif v in ("state_error", "no_instance"):
                out["state_error"] += 1
        return out

    def _ledger_append(self, code: str, flag_sha16: str, verdict: str, *, state_before: str = "",
                       result: dict[str, Any] | None = None, evidence: str = "") -> bool:
        try:
            if self.ledger_path.exists() and self.ledger_path.is_dir():
                return False
            self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
            rec = {
                "ts": int(time.time()),
                "code": code,
                "flag_sha16": flag_sha16,
                "verdict": verdict,
                "state_before": state_before,
                "evidence": _telemetry._redact_string(evidence or "", 300),
            }
            if result:
                rec["result"] = _redact_obj(result)
            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            return True
        except Exception:
            return False

    # ── Commit records / transitions ──
    def _insert_commit(self, conn: sqlite3.Connection, rec: dict[str, Any]) -> None:
        conn.execute(
            """
            INSERT INTO commit_records(
                commit_id, challenge_id, boot_id, target, flag_sha16, source,
                candidate_level, state, verification_id, verification_status,
                idempotency_key, expected_state_version, state_version,
                reason_code, reason, result_json, boot_before, boot_after,
                created_at, updated_at, ledger_logged
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                rec["commit_id"], rec["challenge_id"], rec.get("boot_id") or "", rec.get("target") or "",
                rec["flag_sha16"], rec.get("source") or "", rec.get("candidate_level") or "",
                rec["state"], rec.get("verification_id") or "", rec.get("verification_status") or "",
                rec.get("idempotency_key") or "", str(rec.get("expected_state_version") if rec.get("expected_state_version") is not None else ""),
                str(rec.get("state_version") if rec.get("state_version") is not None else ""),
                rec.get("reason_code") or "", rec.get("reason") or "", rec.get("result_json") or "{}",
                rec.get("boot_before") or "", rec.get("boot_after") or "",
                rec.get("created_at") or _now_iso(), rec.get("updated_at") or _now_iso(), int(rec.get("ledger_logged") or 0),
            ),
        )

    def _transition(self, conn: sqlite3.Connection, commit_id: str, new_state: str, *,
                    reason_code: str = "", reason: str = "", result: dict[str, Any] | None = None,
                    ledger_logged: bool | None = None, boot_before: str | None = None,
                    boot_after: str | None = None) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM commit_records WHERE commit_id=?", (commit_id,)).fetchone()
        if not row:
            return None
        old_state = row["state"]
        if new_state not in COMMIT_STATES:
            raise ValueError(f"bad_state:{new_state}")
        now = _now_iso()
        res_json = row["result_json"] if result is None else json.dumps(_redact_obj(result), ensure_ascii=False, separators=(",", ":"))
        conn.execute(
            """UPDATE commit_records SET state=?, reason_code=?, reason=?, result_json=?, updated_at=?,
               ledger_logged=COALESCE(?, ledger_logged), boot_before=COALESCE(?, boot_before), boot_after=COALESCE(?, boot_after)
               WHERE commit_id=?""",
            (new_state, reason_code or row["reason_code"], reason or row["reason"], res_json, now,
             None if ledger_logged is None else int(bool(ledger_logged)),
             boot_before, boot_after, commit_id),
        )
        eid = self._append_event(
            "commit_state_changed",
            {
                "commit_id": commit_id, "challenge_id": row["challenge_id"],
                "from_state": old_state, "to_state": new_state,
                "candidate_level": row["candidate_level"], "source": row["source"],
                "verification_status": row["verification_status"],
                "reason_code": reason_code, "state_version": row["state_version"],
            },
            code=row["challenge_id"], boot_id=row["boot_id"] or "",
            refs=[commit_id] + ([row["verification_id"]] if row["verification_id"] else []),
        )
        conn.execute(
            "INSERT INTO commit_history(commit_id, state, reason_code, reason, ts, event_id) VALUES(?,?,?,?,?,?)",
            (commit_id, new_state, reason_code or "", reason or "", time.time(), eid or ""),
        )
        conn.commit()
        return self.get_commit(commit_id, conn=conn)

    def get_commit(self, commit_id: str, *, conn: sqlite3.Connection | None = None) -> dict[str, Any] | None:
        own = conn is None
        if conn is None:
            conn = self.connect()
        try:
            r = conn.execute("SELECT * FROM commit_records WHERE commit_id=?", (commit_id,)).fetchone()
            if not r:
                return None
            out = dict(r)
            try:
                out["result"] = json.loads(out.pop("result_json") or "{}")
            except Exception:
                out["result"] = {}
            hist = [dict(x) for x in conn.execute("SELECT state, reason_code, reason, ts, event_id FROM commit_history WHERE commit_id=? ORDER BY history_id", (commit_id,))]
            out["history"] = hist
            return out
        finally:
            if own:
                conn.close()

    def _find_by_idempotency(self, key: str) -> dict[str, Any] | None:
        if not key:
            return None
        conn = self.connect()
        try:
            r = conn.execute(
                "SELECT commit_id FROM commit_records WHERE idempotency_key=? ORDER BY created_at DESC LIMIT 1",
                (key,),
            ).fetchone()
            return self.get_commit(r["commit_id"], conn=conn) if r else None
        finally:
            conn.close()

    def _evaluate(self, candidate: dict[str, Any], current_state: dict[str, Any]) -> dict[str, Any]:
        cl = candidate or {}
        st = current_state or {}
        code = str(cl.get("challenge_id") or cl.get("code") or "").strip()
        flag = str(cl.get("flag") or "").strip()
        flag_h = sha16(flag) if flag else ""
        current_boot = str(st.get("current_boot") or st.get("boot_id") or "")
        current_target = str(st.get("current_target") or st.get("target") or "")
        level = classify_candidate(cl, current_boot=current_boot, current_target=current_target)
        verification = self.verifier.verify(cl, current_boot=current_boot, current_target=current_target)
        reasons: list[dict[str, str]] = []
        state_version = st.get("state_version")
        expected_version = cl.get("expected_state_version", st.get("expected_state_version"))
        if state_version is not None and expected_version is not None and str(expected_version) != str(state_version):
            reasons.append({"code": "state_version_conflict", "detail": f"expected={expected_version} actual={state_version}"})
        if not code or not flag:
            reasons.append({"code": "missing_code_or_flag", "detail": "challenge_id/code and flag are required"})
        if level["blocked"] or level["level"] == "L3":
            reasons.append({"code": "untrusted_candidate", "detail": ",".join(level.get("reasons", []))})
        if verification["status"] in ("CONTRADICTED", "FAILED", "BLOCKED"):
            reasons.append({"code": "verification_" + verification["status"].lower(), "detail": ",".join(verification.get("limitations", []))})
        if level["level"] == "L2":
            if verification["status"] != "VERIFIED":
                reasons.append({"code": "reverify_required", "detail": f"L2 requires VERIFIED, got {verification['status']}"})
        elif level["level"] in ("L0", "L1"):
            if verification["status"] not in ("VERIFIED", "PARTIAL"):
                reasons.append({"code": "missing_fresh_evidence", "detail": f"status={verification['status']} limitations={verification.get('limitations', [])}"})
        counters = self.ledger_counters(code) if code else {}
        if code and flag_h and flag_h in counters.get("flags", set()):
            reasons.append({"code": "duplicate_scored_flag", "detail": "exact flag_sha16 already scored on this code"})
        if code and int(counters.get("wrong_recent", 0)) >= self.wrong_cap:
            reasons.append({"code": "wrong_cap", "detail": f"recent wrong verdicts={counters.get('wrong_recent')} cap={self.wrong_cap}"})
        if st.get("is_completed") is True:
            reasons.append({"code": "challenge_completed", "detail": "is_completed=true"})
        flag_total = st.get("flag_total")
        solved = st.get("solved_flags", st.get("flags", st.get("correct_flag_count")))
        try:
            if flag_total is not None and int(flag_total) > 0 and solved is not None and int(solved) >= int(flag_total):
                reasons.append({"code": "challenge_completed", "detail": f"solved={solved}/{flag_total}"})
        except Exception:
            pass
        container_status = str(st.get("container_status") or "").strip().lower()
        if container_status not in ("available", "running"):
            reasons.append({"code": "instance_not_available", "detail": f"container_status={container_status or 'unknown'}"})
        return {
            "code": code, "flag_sha16": flag_h, "level": level,
            "verification": verification, "reasons": reasons,
            "current_boot": current_boot, "current_target": current_target,
            "state_version": state_version, "expected_state_version": expected_version,
            "container_status": container_status,
            "idempotency_key": str(cl.get("idempotency_key") or f"{code}:{flag_h}:{cl.get('boot_id') or current_boot}"),
            "counters": {k: (sorted(v) if isinstance(v, set) else v) for k, v in counters.items()},
        }

    def policy_check(self, candidate: dict[str, Any], current_state: dict[str, Any]) -> dict[str, Any]:
        ev = self._evaluate(candidate, current_state)
        ev["ok"] = not ev["reasons"]
        ev["decision"] = "READY" if ev["ok"] else "REJECTED"
        ev["dry_run"] = True
        ev["auto_start_enabled"] = self.auto_start
        return ev

    def submit_candidate(self, candidate: dict[str, Any], current_state: dict[str, Any],
                         transport: Any, *, dry_run: bool = False) -> dict[str, Any]:
        cl = candidate or {}
        st = dict(current_state or {})
        flag = str(cl.get("flag") or "").strip()
        ev = self._evaluate(cl, st)
        code = ev["code"]
        flag_h = ev["flag_sha16"]
        idem = ev["idempotency_key"]
        if dry_run:
            ev["ok"] = not ev["reasons"]
            ev["decision"] = "READY" if ev["ok"] else "REJECTED"
            ev["dry_run"] = True
            return ev
        if not code or not flag:
            return {"ok": False, "decision": "REJECTED", "reasons": ev["reasons"], "dry_run": False}
        existing = self._find_by_idempotency(idem)
        if existing:
            state = existing["state"]
            if state in ("ACCEPTED", "DUPLICATE", "WRONG", "REJECTED"):
                return {"ok": state in ("ACCEPTED", "DUPLICATE"), "decision": "idempotent_existing",
                        "state": state, "commit_id": existing["commit_id"], "commit": existing,
                        "verification": ev["verification"], "level": ev["level"], "reasons": ev["reasons"]}
            if state == "UNKNOWN_RESULT":
                return {"ok": False, "decision": "requires_reconcile", "state": "UNKNOWN_RESULT",
                        "commit_id": existing["commit_id"], "commit": existing, "reasons": [
                            {"code": "unknown_result_must_reconcile", "detail": "query platform status before retry"}]}
            if state == "SUBMITTING":
                return {"ok": False, "decision": "requires_reconcile", "state": "SUBMITTING",
                        "commit_id": existing["commit_id"], "commit": existing, "reasons": [
                            {"code": "stale_submitting_must_reconcile", "detail": "previous submit in flight/unknown"}]}
        conn = self.connect()
        commit_id = f"commit-{uuid.uuid4().hex[:16]}"
        now = _now_iso()
        try:
            # Create initial record + transition log.
            self._insert_commit(conn, {
                "commit_id": commit_id, "challenge_id": code, "boot_id": cl.get("boot_id") or ev["current_boot"],
                "target": cl.get("target") or ev["current_target"], "flag_sha16": flag_h,
                "source": str(cl.get("source") or ""), "candidate_level": ev["level"]["level"],
                "state": "CANDIDATE", "verification_id": ev["verification"]["verification_id"],
                "verification_status": ev["verification"]["status"], "idempotency_key": idem,
                "expected_state_version": ev["expected_state_version"], "state_version": ev["state_version"],
                "reason_code": "", "reason": "", "result_json": "{}",
                "created_at": now, "updated_at": now, "ledger_logged": 0,
            })
            conn.execute("INSERT INTO commit_history(commit_id, state, reason_code, reason, ts) VALUES(?,?,?,?,?)",
                         (commit_id, "CANDIDATE", "", "", time.time()))
            conn.commit()
            self._transition(conn, commit_id, "VALIDATING", reason_code="start_validation")
            self._append_event("verification_completed", {
                "commit_id": commit_id, "challenge_id": code,
                "verification_id": ev["verification"].get("verification_id"),
                "verification_status": ev["verification"].get("status"),
                "level": ev["level"]["level"],
                "candidate_id": ev["verification"].get("target_object_id"),
                "method": ev["verification"].get("method"),
                "evidence_refs": ev["verification"].get("evidence_refs"),
                "limitations": ev["verification"].get("limitations"),
            }, code=code, boot_id=cl.get("boot_id") or ev["current_boot"], refs=[commit_id, ev["verification"]["verification_id"]])

            # Validate reasons (without instance availability error yet; auto-start may handle it).
            hard_reasons = [r for r in ev["reasons"] if r["code"] != "instance_not_available"]
            if hard_reasons:
                reason_code = hard_reasons[0]["code"]
                reason = "; ".join(f"{r['code']}:{r['detail']}" for r in hard_reasons)
                if reason_code in ("duplicate_scored_flag", "wrong_cap", "instance_not_available", "challenge_completed"):
                    verdict = {"duplicate_scored_flag": "refused_duplicate", "wrong_cap": "refused_wrong_cap",
                               "instance_not_available": "no_instance", "challenge_completed": "refused_completed"}[reason_code]
                    self._ledger_append(code, flag_h, verdict, state_before=ev["container_status"], result={"reason_code": reason_code})
                rec = self._transition(conn, commit_id, "REJECTED", reason_code=reason_code, reason=reason,
                                       result={"reasons": hard_reasons})
                return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                        "commit": rec, "verification": ev["verification"], "level": ev["level"],
                        "reasons": hard_reasons, "dry_run": False}

            # Instance availability + opt-in auto-start.
            boot_before = ev["current_boot"]
            boot_after = boot_before
            auto_started = False
            if ev["container_status"] not in ("available", "running"):
                if self.auto_start and transport is not None and hasattr(transport, "start"):
                    auto_started = True
                    try:
                        transport.start(code)
                        state_fn = getattr(transport, "state", None) or getattr(transport, "status", None)
                        st_after = state_fn(code) if callable(state_fn) else {}
                        if not isinstance(st_after, dict):
                            st_after = {}
                        status_after = str(st_after.get("container_status") or st_after.get("status") or "").lower()
                        boot_after = str(st_after.get("boot_id") or st_after.get("current_boot") or boot_before)
                    except Exception as exc:
                        rec = self._transition(conn, commit_id, "REJECTED", reason_code="start_failed",
                                               reason=f"{type(exc).__name__}: {exc}", boot_before=boot_before, boot_after=boot_after)
                        return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                                "commit": rec, "verification": ev["verification"], "level": ev["level"],
                                "reasons": [{"code": "start_failed", "detail": str(exc)}]}
                    if status_after not in ("available", "running"):
                        rec = self._transition(conn, commit_id, "REJECTED", reason_code="start_not_available",
                                               reason=f"status={status_after}", boot_before=boot_before, boot_after=boot_after)
                        return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                                "commit": rec, "verification": ev["verification"], "level": ev["level"],
                                "reasons": [{"code": "start_not_available", "detail": f"status={status_after}"}]}
                    if boot_before and boot_after and boot_after != boot_before:
                        rec = self._transition(conn, commit_id, "REJECTED", reason_code="boot_changed_after_start",
                                               reason=f"boot {boot_before}->{boot_after}; stale candidate",
                                               boot_before=boot_before, boot_after=boot_after)
                        return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                                "commit": rec, "verification": ev["verification"], "level": ev["level"],
                                "reasons": [{"code": "boot_changed_after_start", "detail": "candidate not auto-upgraded"}]}
                    if cl.get("boot_id") and str(cl.get("boot_id")) != boot_after:
                        rec = self._transition(conn, commit_id, "REJECTED", reason_code="stale_candidate_after_start",
                                               reason=f"candidate boot={cl.get('boot_id')} current={boot_after}",
                                               boot_before=boot_before, boot_after=boot_after)
                        return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                                "commit": rec, "verification": ev["verification"], "level": ev["level"],
                                "reasons": [{"code": "stale_candidate_after_start", "detail": "re-verify on new boot"}]}
                else:
                    rec = self._transition(conn, commit_id, "REJECTED", reason_code="instance_not_available",
                                           reason="auto-start disabled or no transport; not submitting to stopped box",
                                           result={"reasons": [{"code": "instance_not_available"}]})
                    self._ledger_append(code, flag_h, "no_instance", state_before=ev["container_status"],
                                        result={"reason_code": "instance_not_available"})
                    return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                            "commit": rec, "verification": ev["verification"], "level": ev["level"],
                            "reasons": [{"code": "instance_not_available", "detail": "auto-start disabled"}], "dry_run": False}

            if boot_before != boot_after or auto_started:
                self._transition(conn, commit_id, "VALIDATING", reason_code="auto_start_completed",
                                 reason=f"boot {boot_before}->{boot_after}", boot_before=boot_before, boot_after=boot_after)
            # READY -> SUBMITTING.
            self._transition(conn, commit_id, "READY", reason_code="validated")
            self._transition(conn, commit_id, "SUBMITTING", reason_code="submit_requested",
                             boot_before=boot_before, boot_after=boot_after)
            if transport is None or not hasattr(transport, "submit"):
                rec = self._transition(conn, commit_id, "REJECTED", reason_code="no_transport",
                                       reason="no submit transport configured")
                return {"ok": False, "decision": "REJECTED", "state": "REJECTED", "commit_id": commit_id,
                        "commit": rec, "verification": ev["verification"], "level": ev["level"],
                        "reasons": [{"code": "no_transport", "detail": "transport.submit missing"}]}
            try:
                result = transport.submit(code, flag)
            except TransportTimeout as exc:
                rec = self._transition(conn, commit_id, "UNKNOWN_RESULT", reason_code="submit_timeout",
                                       reason=str(exc) or "timeout", result={"state": "UNKNOWN_RESULT", "error": "timeout"},
                                       ledger_logged=True)
                self._ledger_append(code, flag_h, "state_error", state_before="available",
                                    result={"state": "UNKNOWN_RESULT", "error": "timeout"})
                return {"ok": False, "decision": "UNKNOWN_RESULT", "state": "UNKNOWN_RESULT",
                        "commit_id": commit_id, "commit": rec, "verification": ev["verification"],
                        "level": ev["level"], "reasons": [{"code": "submit_timeout", "detail": "reconcile before retry"}]}
            except TransportError as exc:
                rec = self._transition(conn, commit_id, "UNKNOWN_RESULT", reason_code="transport_error",
                                       reason=f"{type(exc).__name__}:{exc}", result={"state": "UNKNOWN_RESULT", "status": exc.status},
                                       ledger_logged=True)
                self._ledger_append(code, flag_h, "state_error", state_before="available",
                                    result={"state": "UNKNOWN_RESULT", "status": exc.status})
                return {"ok": False, "decision": "UNKNOWN_RESULT", "state": "UNKNOWN_RESULT",
                        "commit_id": commit_id, "commit": rec, "verification": ev["verification"],
                        "level": ev["level"], "reasons": [{"code": "transport_error", "detail": str(exc)}]}
            except Exception as exc:
                rec = self._transition(conn, commit_id, "UNKNOWN_RESULT", reason_code="transport_exception",
                                       reason=f"{type(exc).__name__}: {exc}", result={"state": "UNKNOWN_RESULT"},
                                       ledger_logged=True)
                self._ledger_append(code, flag_h, "state_error", state_before="available",
                                    result={"state": "UNKNOWN_RESULT", "error": type(exc).__name__})
                return {"ok": False, "decision": "UNKNOWN_RESULT", "state": "UNKNOWN_RESULT",
                        "commit_id": commit_id, "commit": rec, "verification": ev["verification"],
                        "level": ev["level"], "reasons": [{"code": "transport_exception", "detail": str(exc)}]}
            res = result if isinstance(result, dict) else {}
            dup = bool(res.get("duplicate"))
            correct = bool(res.get("correct"))
            if dup:
                final_state, verdict = "DUPLICATE", "duplicate"
            elif correct:
                final_state, verdict = "ACCEPTED", "correct"
            elif "correct" in res:
                final_state, verdict = "WRONG", "wrong"
            else:
                final_state, verdict = "UNKNOWN_RESULT", "state_error"
            sanitized_result = _redact_obj(res)
            self._ledger_append(code, flag_h, verdict, state_before="available", result=sanitized_result)
            rec = self._transition(conn, commit_id, final_state, reason_code=verdict,
                                   reason=verdict, result=sanitized_result, ledger_logged=True,
                                   boot_before=boot_before, boot_after=boot_after)
            return {
                "ok": final_state in ("ACCEPTED", "DUPLICATE"),
                "decision": final_state, "state": final_state, "commit_id": commit_id,
                "commit": rec, "verification": ev["verification"], "level": ev["level"],
                "result": sanitized_result, "auto_started": auto_started,
                "boot_before": boot_before, "boot_after": boot_after, "reasons": ev["reasons"],
            }
        finally:
            conn.close()

    def reconcile_unknown(self, commit_id: str, transport: Any) -> dict[str, Any]:
        conn = self.connect()
        try:
            rec = self.get_commit(commit_id, conn=conn)
            if not rec:
                return {"ok": False, "error": "commit_missing"}
            if rec["state"] != "UNKNOWN_RESULT":
                return {"ok": False, "error": f"state_not_unknown:{rec['state']}", "commit": rec}
            if transport is None or not hasattr(transport, "query_status"):
                return {"ok": False, "error": "transport_query_status_missing", "commit": rec}
            try:
                status = transport.query_status(rec["challenge_id"]) or {}
            except Exception as exc:
                return {"ok": False, "error": f"query_failed:{type(exc).__name__}:{exc}", "commit": rec}
            verdict = str(status.get("verdict") or "").lower()
            accepted = status.get("accepted") if "accepted" in status else None
            if verdict in ("correct", "accepted") or (accepted is True and not status.get("duplicate")):
                self._ledger_append(rec["challenge_id"], rec["flag_sha16"], "correct", state_before="available", result=_redact_obj(status))
                new = self._transition(conn, commit_id, "ACCEPTED", reason_code="reconciled_accepted", reason="platform query accepted", result=status, ledger_logged=True)
                return {"ok": True, "state": "ACCEPTED", "commit": new}
            if status.get("duplicate") is True or verdict == "duplicate":
                self._ledger_append(rec["challenge_id"], rec["flag_sha16"], "duplicate", state_before="available", result=_redact_obj(status))
                new = self._transition(conn, commit_id, "DUPLICATE", reason_code="reconciled_duplicate", reason="platform query duplicate", result=status, ledger_logged=True)
                return {"ok": True, "state": "DUPLICATE", "commit": new}
            if verdict == "wrong" or accepted is False and status.get("confirmed_not_submitted") is not True:
                if verdict == "wrong":
                    self._ledger_append(rec["challenge_id"], rec["flag_sha16"], "wrong", state_before="available", result=_redact_obj(status))
                    new = self._transition(conn, commit_id, "WRONG", reason_code="reconciled_wrong", reason="platform query wrong", result=status, ledger_logged=True)
                    return {"ok": False, "state": "WRONG", "commit": new}
            if status.get("confirmed_not_submitted") is True or accepted is False:
                new = self._transition(conn, commit_id, "READY", reason_code="reconciled_not_submitted", reason="platform confirmed not accepted; no automatic retry", result=status)
                return {"ok": True, "state": "READY", "commit": new, "note": "explicit retry required"}
            return {"ok": False, "state": "UNKNOWN_RESULT", "commit": rec, "note": "platform result still unknown"}
        finally:
            conn.close()


def _read_json_arg(path_or_dash: str) -> Any:
    if not path_or_dash or path_or_dash == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(path_or_dash).read_text(encoding="utf-8")
    if not raw.strip():
        raise ValueError("empty JSON")
    return json.loads(raw)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Independent verifier + commit governance (offline policy tools)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    cl = sub.add_parser("classify")
    cl.add_argument("--candidate", required=True)
    cl.add_argument("--current-boot", required=True)
    cl.add_argument("--current-target", default="")

    vf = sub.add_parser("verify")
    vf.add_argument("--candidate", required=True)
    vf.add_argument("--current-boot", required=True)
    vf.add_argument("--current-target", default="")

    pc = sub.add_parser("policy-check")
    pc.add_argument("--candidate", default=None)
    pc.add_argument("--state", default=None)
    pc.add_argument("--bundle", default=None)
    pc.add_argument("--work", default=None)
    pc.add_argument("--db", default=None)
    pc.add_argument("--ledger", default=None)
    pc.add_argument("--auto-start", action="store_true", default=None)

    ll = sub.add_parser("ledger-log")
    ll.add_argument("--work", default=None)
    ll.add_argument("--db", default=None)
    ll.add_argument("--ledger", default=None)

    ls = sub.add_parser("ledger-status")
    ls.add_argument("--work", default=None)
    ls.add_argument("--ledger", default=None)
    ls.add_argument("--code", default="")

    cs = sub.add_parser("commit-show")
    cs.add_argument("--work", default=None)
    cs.add_argument("--db", default=None)
    cs.add_argument("--id", required=True)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "classify":
            cand = _read_json_arg(args.candidate)
            out = classify_candidate(cand, current_boot=args.current_boot, current_target=args.current_target)
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "verify":
            cand = _read_json_arg(args.candidate)
            out = IndependentVerifier().verify(cand, current_boot=args.current_boot, current_target=args.current_target)
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "policy-check":
            if args.bundle:
                bundle = _read_json_arg(args.bundle)
                if not isinstance(bundle, dict):
                    raise ValueError("bundle must be an object")
                cand = bundle.get("candidate")
                st = bundle.get("state") or {}
            else:
                if not args.candidate or not args.state:
                    raise ValueError("--candidate and --state are required without --bundle")
                cand = _read_json_arg(args.candidate)
                st = _read_json_arg(args.state)
            gw = CommitGateway(work_dir=args.work, db_path=args.db, ledger_path=args.ledger, auto_start=args.auto_start)
            out = gw.policy_check(cand, st)
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0 if out.get("ok") else 1
        if args.cmd == "ledger-log":
            bundle = _read_json_arg("-")
            if not isinstance(bundle, dict):
                raise ValueError("ledger-log input must be an object")
            gw = CommitGateway(work_dir=args.work, db_path=args.db, ledger_path=args.ledger)
            code = str(bundle.get("code") or bundle.get("challenge_id") or "").strip()
            flag = str(bundle.get("flag") or "")
            verdict = str(bundle.get("verdict") or "state_error")
            if not code or not flag:
                print(json.dumps({"ok": False, "error": "code and flag required"}, ensure_ascii=False))
                return 1
            flag_h = sha16(flag)
            ok_ledger = gw._ledger_append(code, flag_h, verdict, state_before=str(bundle.get("state_before") or ""),
                                           result=bundle.get("result") if isinstance(bundle.get("result"), dict) else None,
                                           evidence=str(bundle.get("evidence") or ""))
            if not ok_ledger:
                print(json.dumps({"ok": False, "error": "LEDGER_WRITE_FAILED", "flag_sha16": flag_h, "verdict": verdict}, ensure_ascii=False))
                return 1
            candidate_id = str(bundle.get("candidate_id") or f"candidate-{uuid.uuid4().hex[:12]}")
            eid = gw._append_event("commit_ledger_logged", {
                "challenge_id": code, "candidate_id": candidate_id, "verdict": verdict,
                "state_before": str(bundle.get("state_before") or ""),
            }, code=code, boot_id=str(bundle.get("boot_id") or ""), refs=[candidate_id])
            print(json.dumps({"ok": True, "flag_sha16": flag_h, "verdict": verdict, "event_id": eid, "candidate_id": candidate_id}, ensure_ascii=False))
            return 0
        if args.cmd == "ledger-status":
            gw = CommitGateway(work_dir=args.work, ledger_path=args.ledger)
            if args.code:
                c = gw.ledger_counters(args.code)
                c["flags"] = sorted(c["flags"])
                out = {"ledger": str(gw.ledger_path), "code": args.code, "counters": c}
            else:
                rows = gw.ledger_rows()
                codes = sorted({str(r.get("code")) for r in rows if r.get("code")})
                out = {"ledger": str(gw.ledger_path), "rows": len(rows), "codes": {c: {k: (sorted(v) if isinstance(v, set) else v) for k, v in gw.ledger_counters(c).items()} for c in codes}}
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "commit-show":
            gw = CommitGateway(work_dir=args.work, db_path=args.db)
            rec = gw.get_commit(args.id)
            if not rec:
                print(json.dumps({"ok": False, "error": "not_found"}, ensure_ascii=False))
                return 1
            print(json.dumps({"ok": True, "commit": rec}, ensure_ascii=False, indent=1))
            return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
