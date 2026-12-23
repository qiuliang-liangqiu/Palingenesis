#!/usr/bin/env python3
"""Scoped NegativeResult store for Phase-1/2 (shadow-only; no global hard blocks)."""
from __future__ import annotations

import copy
import datetime as _dt
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

_BIN_DIR = Path(__file__).resolve().parent
if str(_BIN_DIR) not in sys.path:
    sys.path.insert(0, str(_BIN_DIR))
import state_store as _state  # noqa: E402
import telemetry as _telemetry  # noqa: E402

CONFIDENCE_RANK = {"low": 1, "medium": 2, "high": 3, "verified": 4}


def _now_iso() -> str:
    return _state._now_iso()


def _parse_epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        return _dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _canonical_condition(cond: Any) -> str:
    if not isinstance(cond, dict):
        return "{}"
    return json.dumps(cond, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


class NegativeMemory:
    def __init__(self, work_dir: str | os.PathLike | None = None, db_path: str | os.PathLike | None = None):
        self.work = Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")
        default_db = os.environ.get("TBENCH_STATE_DB") or os.environ.get("TBENCH_ORCH_DB") or str(self.work / "orchestrator.db")
        self.db_path = Path(db_path or default_db)
        self.store = _state.StateStore(self.work, self.db_path)

    def _boot(self, code: str) -> str:
        try:
            return str((json.loads((self.work / "teams" / code / "BOOT.json").read_text(encoding="utf-8")) or {}).get("boot_id") or "")
        except Exception:
            return ""

    def _append_event(self, obj: dict[str, Any], action: str, revision: int) -> str:
        info = _telemetry.ensure_run(self.work)
        event_id = _telemetry._new_event_id()
        event = {
            "schema_version": 1,
            "event_id": event_id,
            "timestamp": _telemetry._utc_now(),
            "run_id": str(info.get("run_id") or ""),
            "challenge_id": obj.get("challenge_id") or None,
            "boot_id": obj.get("boot_id") or None,
            "actor": "negative_memory",
            "event_type": "negative_result_appended",
            "object_refs": [obj["negative_id"]],
            "payload": {"action": action, "revision": revision, "object": obj},
            "config_hash": str(info.get("config_hash") or ""),
        }
        written = _telemetry.append_prebuilt_event(event, work_dir=self.work)
        return str((written or {}).get("event_id") or event_id)

    def get(self, negative_id: str) -> dict[str, Any] | None:
        conn = self.store.connect()
        try:
            row = conn.execute("SELECT data_json FROM negative_results WHERE negative_id=?", (negative_id,)).fetchone()
            return json.loads(row["data_json"]) if row else None
        finally:
            conn.close()

    def list(self, challenge_id: str | None = None, method: str | None = None,
             *, active_only: bool = False, now: float | None = None) -> list[dict[str, Any]]:
        conn = self.store.connect()
        try:
            sql = "SELECT data_json FROM negative_results"
            clauses: list[str] = []
            params: list[Any] = []
            if challenge_id:
                clauses.append("challenge_id=?")
                params.append(challenge_id)
            if method:
                clauses.append("method=?")
                params.append(method)
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY created_at, negative_id"
            objs = [json.loads(r["data_json"]) for r in conn.execute(sql, params)]
        finally:
            conn.close()
        if active_only:
            now_ts = now if now is not None else _dt.datetime.now(_dt.timezone.utc).timestamp()
            objs = [o for o in objs if self._active(o, now_ts)]
        return objs

    @staticmethod
    def _active(obj: dict[str, Any], now_ts: float | None = None) -> bool:
        exp = _parse_epoch(obj.get("expires_at"))
        if exp is None:
            return True
        now_ts = now_ts if now_ts is not None else _dt.datetime.now(_dt.timezone.utc).timestamp()
        return now_ts < exp

    def record(
        self,
        challenge_id: str,
        method: str,
        *,
        target: str = "",
        identity: str = "",
        path: str = "",
        condition: dict[str, Any] | None = None,
        boot_id: str | None = None,
        result: str = "no_effect",
        confidence: str = "low",
        evidence_refs: list[str] | None = None,
        attempt_count: int = 1,
        expires_at: str | None = None,
        decay_policy: str = "time_and_condition",
        retry_policy: str = "require_new_condition",
        negative_id: str | None = None,
    ) -> dict[str, Any]:
        code = str(challenge_id or "").strip()
        m = str(method or "").strip()
        conf = str(confidence or "low").lower()
        if not code or not m:
            return {"ok": False, "error": "challenge_id and method required"}
        if conf not in CONFIDENCE_RANK:
            return {"ok": False, "error": f"bad_confidence:{conf}"}
        refs = [str(x) for x in (evidence_refs or []) if str(x)]
        if conf == "verified" and not refs:
            return {"ok": False, "error": "verified_negative_requires_evidence_refs"}
        try:
            attempts = max(1, int(attempt_count))
        except Exception:
            return {"ok": False, "error": "bad_attempt_count"}
        cond = condition if isinstance(condition, dict) else {}
        boot = str(boot_id if boot_id is not None else self._boot(code))
        obj_new = _telemetry.sanitize({
            "negative_id": negative_id or f"neg-{uuid.uuid4().hex[:16]}",
            "challenge_id": code,
            "method": m,
            "target": str(target or ""),
            "identity": str(identity or ""),
            "path": str(path or ""),
            "condition": cond,
            "boot_id": boot,
            "result": str(result or "no_effect"),
            "confidence": conf,
            "evidence_refs": refs,
            "attempt_count": attempts,
            "created_at": _now_iso(),
            "expires_at": expires_at,
            "decay_policy": str(decay_policy or "time_and_condition"),
            "retry_policy": str(retry_policy or "require_new_condition"),
        })
        existing = None
        if negative_id:
            existing = self.get(negative_id)
        else:
            for cand in self.list(code, m, active_only=False):
                if (str(cand.get("target") or "") == obj_new["target"]
                        and str(cand.get("identity") or "") == obj_new["identity"]
                        and str(cand.get("path") or "") == obj_new["path"]
                        and _canonical_condition(cand.get("condition")) == _canonical_condition(cond)
                        and str(cand.get("boot_id") or "") == boot):
                    existing = cand
                    break
        if existing is not None:
            merged = copy.deepcopy(existing)
            merged["attempt_count"] = int(existing.get("attempt_count") or 1) + attempts
            if CONFIDENCE_RANK.get(conf, 0) > CONFIDENCE_RANK.get(str(existing.get("confidence") or "low"), 0):
                merged["confidence"] = conf
            merged["evidence_refs"] = sorted(set(existing.get("evidence_refs") or []) | set(refs))
            merged["result"] = obj_new["result"]
            if expires_at is not None:
                merged["expires_at"] = expires_at
            if decay_policy:
                merged["decay_policy"] = obj_new["decay_policy"]
            if retry_policy:
                merged["retry_policy"] = obj_new["retry_policy"]
            obj = _telemetry.sanitize(merged)
            obj["negative_id"] = str(existing["negative_id"])
            action = "update"
            revision = int((self._rev(obj["negative_id"]) or 0) + 1)
        else:
            obj = obj_new
            action = "create"
            revision = 1
        errors = _state.validate_negative_result(obj)
        if errors:
            return {"ok": False, "error": "invalid_negative_result", "errors": errors}
        event_id = self._append_event(obj, action, revision)
        conn = self.store.connect()
        try:
            with conn:
                _state.apply_negative_result(
                    conn, obj, action=action, event_id=event_id,
                    seq=_state._next_negative_seq(conn), expected_revision=revision,
                )
            conn.execute("INSERT OR REPLACE INTO state_projection_meta(key,value) VALUES('last_event_id',?)", (event_id,))
            conn.commit()
        except Exception as exc:
            conn.rollback()
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "event_id": event_id}
        finally:
            conn.close()
        return {
            "ok": True, "negative_id": obj["negative_id"], "action": action,
            "revision": revision, "event_id": event_id, "negative": obj,
        }

    def _rev(self, negative_id: str) -> int | None:
        conn = self.store.connect()
        try:
            row = conn.execute("SELECT revision FROM negative_results WHERE negative_id=?", (negative_id,)).fetchone()
            return int(row["revision"]) if row else None
        finally:
            conn.close()

    def record_dead_end(self, challenge_id: str, method: str, **kwargs: Any) -> dict[str, Any]:
        """DANCE DEAD_END is a soft task result; never auto-verified/global."""
        kwargs.setdefault("confidence", "low")
        kwargs.setdefault("result", "no_effect")
        kwargs.setdefault("attempt_count", 1)
        return self.record(challenge_id, method, **kwargs)

    @staticmethod
    def _scope_from(neg: dict[str, Any]) -> dict[str, Any]:
        return {
            "target": str(neg.get("target") or ""),
            "identity": str(neg.get("identity") or ""),
            "path": str(neg.get("path") or ""),
            "condition": _canonical_condition(neg.get("condition")),
            "boot_id": str(neg.get("boot_id") or ""),
        }

    def retry_allowed(
        self,
        neg: dict[str, Any],
        *,
        target: str | None = None,
        identity: str | None = None,
        path: str | None = None,
        condition: dict[str, Any] | None = None,
        boot_id: str | None = None,
        new_positive_evidence: bool = False,
        override_reason: str = "",
    ) -> dict[str, Any]:
        if not self._active(neg):
            return {"allowed": True, "reasons": ["expired"]}
        reasons: list[str] = []
        if boot_id is not None and str(boot_id) != str(neg.get("boot_id") or ""):
            reasons.append("boot_changed")
        if identity is not None and str(identity) != str(neg.get("identity") or ""):
            reasons.append("identity_changed")
        if path is not None and str(path) != str(neg.get("path") or ""):
            reasons.append("path_changed")
        if condition is not None and _canonical_condition(condition) != _canonical_condition(neg.get("condition")):
            reasons.append("condition_changed")
        if target is not None and str(target) != str(neg.get("target") or ""):
            reasons.append("target_changed")
        if new_positive_evidence:
            reasons.append("new_positive_evidence")
        if str(override_reason or "").strip():
            reasons.append("commander_override")
        return {"allowed": bool(reasons), "reasons": reasons}

    def evaluate(
        self,
        challenge_id: str,
        method: str,
        *,
        target: str = "",
        identity: str = "",
        path: str = "",
        condition: dict[str, Any] | None = None,
        boot_id: str = "",
        new_positive_evidence: bool = False,
        override_reason: str = "",
        now: float | None = None,
    ) -> dict[str, Any]:
        negs = self.list(challenge_id, method, active_only=True, now=now)
        if not negs:
            return {"decision": "allow", "effect": "none", "penalty": 0.0, "matched_negative_id": None,
                    "retry_allowed": False, "reasons": ["no_matching_negative"]}
        cond = condition if isinstance(condition, dict) else {}
        desired = {"target": str(target or ""), "identity": str(identity or ""), "path": str(path or ""),
                   "condition": _canonical_condition(cond), "boot_id": str(boot_id or "")}
        exact: list[dict[str, Any]] = []
        scope_diff_notes: list[str] = []
        for neg in negs:
            nscope = self._scope_from(neg)
            if all(nscope[k] == desired[k] for k in desired if desired[k] != ""):
                # Empty candidate fields match only empty negative fields for safety.
                if all(nscope[k] == desired[k] for k in desired):
                    exact.append(neg)
                    continue
            retry = self.retry_allowed(
                neg, target=target, identity=identity, path=path, condition=cond, boot_id=boot_id,
                new_positive_evidence=new_positive_evidence, override_reason=override_reason,
            )
            scope_diff_notes.extend(retry.get("reasons") or [])
        if not exact:
            if scope_diff_notes:
                return {"decision": "allow_retry", "effect": "none", "penalty": 0.0, "matched_negative_id": None,
                        "retry_allowed": True, "reasons": sorted(set(scope_diff_notes))}
            return {"decision": "allow", "effect": "none", "penalty": 0.0, "matched_negative_id": None,
                    "retry_allowed": False, "reasons": ["no_exact_scope_negative"]}
        # Strongest exact-scope negative wins.
        exact.sort(key=lambda n: (CONFIDENCE_RANK.get(str(n.get("confidence") or "low"), 0), int(n.get("attempt_count") or 1)), reverse=True)
        neg = exact[0]
        retry = self.retry_allowed(
            neg, target=target, identity=identity, path=path, condition=cond, boot_id=boot_id,
            new_positive_evidence=new_positive_evidence, override_reason=override_reason,
        )
        if retry.get("allowed"):
            return {"decision": "allow_retry", "effect": "none", "penalty": 0.0,
                    "matched_negative_id": neg["negative_id"], "retry_allowed": True,
                    "reasons": retry.get("reasons", [])}
        conf = str(neg.get("confidence") or "low")
        attempts = int(neg.get("attempt_count") or 1)
        if conf == "verified":
            return {"decision": "blocked_scoped", "effect": "verified_negative_scoped_block", "penalty": 5.0,
                    "matched_negative_id": neg["negative_id"], "retry_allowed": False,
                    "reasons": ["verified_negative_same_scope"]}
        if conf == "high" or attempts >= 2:
            return {"decision": "downgrade_strong", "effect": "require_explanation", "penalty": 0.75,
                    "matched_negative_id": neg["negative_id"], "retry_allowed": False,
                    "reasons": [f"attempts={attempts}", f"confidence={conf}"]}
        return {"decision": "downgrade_light", "effect": "soft_penalty", "penalty": 0.25,
                "matched_negative_id": neg["negative_id"], "retry_allowed": False,
                "reasons": [f"attempts={attempts}", f"confidence={conf}"]}


def main() -> int:
    # Minimal CLI for direct negative-result inspection; planner_shadow.py has full CLI.
    import argparse
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("list")
    l.add_argument("--challenge", default=None)
    l.add_argument("--method", default=None)
    l.add_argument("--work", default=None)
    a = ap.parse_args()
    nm = NegativeMemory(work_dir=getattr(a, "work", None))
    if a.cmd == "list":
        print(json.dumps({"ok": True, "negatives": nm.list(a.challenge, a.method)}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
