#!/usr/bin/env python3
"""Phase-2 shadow adaptive scheduler + resource ledger (default legacy/no behavior change).

Key rules:
  * AUTO_TEAM_POLICY=legacy|shadow|diverse; default legacy. This module only
    computes shadow suggestions; it NEVER dispatches/cancels jobs or edits
    plan.json / work_items.json.
  * Diverse selection only uses eligible ShadowPlanner actions, requires different
    repetition/direction keys, and leaves simple tasks on the main-direct path.
  * should_continue_box() implements the soft/hard/value-based continuation rule;
    it is shadow-only and never closes a container.
  * Resource usage is recorded in SQLite + sanitized events.
"""
from __future__ import annotations

import argparse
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
import coverage_dag as _dagmod  # noqa: E402
import planner_shadow as _planner  # noqa: E402
import telemetry as _telemetry  # noqa: E402

SUPPORTED_POLICIES = ("legacy", "shadow", "diverse")
REQUIRED_DISPATCH_FIELDS = (
    "dispatch_id", "challenge_id", "worker_id", "hypothesis_id", "method_class",
    "repetition_key", "dispatch_reason", "expected_gain", "started_at", "finished_at",
    "timeout_reason", "cancel_reason", "session_id", "token_usage", "evidence_delta",
    "coverage_delta", "score_delta",
)
TIER_SOFT_DEFAULT = {"easy": 300, "medium": 600, "hard": 1800, "credential": 300, "intel": 1200}
TIER_HARD_DEFAULT = {"easy": 600, "medium": 1200, "hard": 3600, "credential": 300, "intel": 2700}


def _now_iso() -> str:
    return _state._now_iso()


def _parse_epoch(ts: Any) -> float | None:
    if not ts:
        return None
    try:
        return _state._dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def should_continue_box(box: dict[str, Any], global_budget: dict[str, Any] | float | int) -> dict[str, Any]:
    """Pure shadow decision: continue | review | close, with explicit reasons."""
    b = box or {}
    if isinstance(global_budget, dict):
        remaining = float(global_budget.get("remaining", b.get("global_budget_remaining", 0)))
    else:
        remaining = float(global_budget)
    base = {"shadow_only": True, "action": "continue", "decision": "continue", "reasons": [], "requires_commander_review": False}

    def out(action: str, reason: str, **extra: Any) -> dict[str, Any]:
        r = dict(base)
        r["action"] = action
        r["decision"] = action
        r["reasons"] = [reason]
        r["reasons"].extend(extra.pop("more_reasons", []))
        r["requires_commander_review"] = action == "review"
        r.update(extra)
        return r

    if remaining <= 0:
        return out("close", "budget_exhausted", remaining=remaining)
    if b.get("platform_deadline_reached"):
        return out("close", "platform_deadline_reached", remaining=remaining)
    flags = int(b.get("flags") or 0)
    total = int(b.get("flag_total") or 0)
    if total > 0 and flags >= total:
        if b.get("within_completed_grace"):
            return out("continue", "completed_within_grace", remaining=remaining)
        return out("close", "completed", remaining=remaining)
    if b.get("has_running_high_value_step"):
        return out("continue", "running_high_value_step", remaining=remaining)
    if b.get("has_recent_verified_progress"):
        return out("continue", "recent_verified_progress", remaining=remaining)
    if b.get("has_uncovered_goal_with_evidence"):
        return out("continue", "uncovered_goal_with_evidence", remaining=remaining)
    if b.get("has_only_repeated_low_information_attempts"):
        return out("close", "repeated_low_information_attempts", remaining=remaining)
    if b.get("tier_soft_deadline_reached"):
        return out("review", "tier_soft_deadline_commander_review", remaining=remaining)
    if b.get("within_stall_grace", True):
        return out("continue", "within_stall_grace", remaining=remaining)
    return out("close", "stall_grace_exhausted", remaining=remaining)


class AdaptiveScheduler:
    def __init__(self, work_dir: str | os.PathLike | None = None, db_path: str | os.PathLike | None = None,
                 policy: str | None = None, auto_team: str | None = None):
        self.work = Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")
        default_db = os.environ.get("TBENCH_STATE_DB") or os.environ.get("TBENCH_ORCH_DB") or str(self.work / "orchestrator.db")
        self.db_path = Path(db_path or default_db)
        pol = str(policy or os.environ.get("AUTO_TEAM_POLICY") or "legacy").strip().lower()
        if pol not in SUPPORTED_POLICIES:
            pol = "legacy"
        self.policy = pol
        self.auto_team = str(auto_team or os.environ.get("TBENCH_AUTO_TEAM") or "all").strip().lower()
        self.store = _state.StateStore(self.work, self.db_path)
        self.dag = _dagmod.CoverageDAG(self.work, self.db_path)
        self.planner = _planner.ShadowPlanner(self.work, self.db_path)

    def connect(self) -> sqlite3.Connection:
        conn = self.store.connect()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS resource_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                challenge_id TEXT,
                resource_type TEXT NOT NULL,
                amount REAL NOT NULL,
                unit TEXT,
                source TEXT,
                meta_json TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_resource_ledger_code
                ON resource_ledger(challenge_id, resource_type, ts);
            CREATE TABLE IF NOT EXISTS scheduler_decisions (
                decision_id TEXT PRIMARY KEY,
                challenge_id TEXT,
                policy TEXT,
                mode TEXT,
                applied INTEGER NOT NULL DEFAULT 0,
                decision_kind TEXT,
                action TEXT,
                decision_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                event_id TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_scheduler_decisions_code
                ON scheduler_decisions(challenge_id, created_at);
            """
        )
        try:
            conn.execute(
                "INSERT OR IGNORE INTO state_schema_migrations(version, applied_at, note) VALUES(5, ?, ?)",
                (_now_iso(), "shadow adaptive scheduler + resource ledger"),
            )
        except Exception:
            pass
        conn.commit()
        return conn

    def _append_event(self, event_type: str, payload: dict[str, Any], *, code: str = "",
                      boot_id: str = "", actor: str = "scheduler_shadow", refs: list[str] | None = None) -> str:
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
                "payload": _telemetry.sanitize(payload or {}),
                "config_hash": str(info.get("config_hash") or ""),
            }
            written = _telemetry.append_prebuilt_event(event, work_dir=self.work)
            return eid if written else ""
        except Exception:
            return ""

    # ── Resource ledger ──
    def record_usage(self, challenge_id: str, resource_type: str, amount: float, *, unit: str = "",
                     source: str = "manual", meta: dict[str, Any] | None = None) -> dict[str, Any]:
        code = str(challenge_id or "").strip()
        rtype = str(resource_type or "").strip().lower()
        if not rtype:
            return {"ok": False, "error": "resource_type required"}
        try:
            amt = float(amount)
        except Exception:
            return {"ok": False, "error": "bad_amount"}
        meta = meta if isinstance(meta, dict) else {}
        conn = self.connect()
        try:
            now = time.time()
            with conn:
                conn.execute(
                    "INSERT INTO resource_ledger(ts, challenge_id, resource_type, amount, unit, source, meta_json) VALUES(?,?,?,?,?,?,?)",
                    (now, code, rtype, amt, str(unit or ""), str(source or "manual"), json.dumps(_telemetry.sanitize(meta), ensure_ascii=False)),
                )
            rowid = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            eid = self._append_event("resource_usage_recorded", {
                "challenge_id": code, "resource_type": rtype, "amount": amt,
                "unit": str(unit or ""), "source": str(source or "manual"),
            }, code=code, refs=[f"resource-{rowid}"])
            return {"ok": True, "id": int(rowid), "challenge_id": code, "resource_type": rtype, "amount": amt, "event_id": eid}
        finally:
            conn.close()

    def resource_summary(self, challenge_id: str | None = None) -> dict[str, Any]:
        conn = self.connect()
        try:
            sql = "SELECT resource_type, COUNT(*) AS n, COALESCE(SUM(amount),0) AS total, MAX(ts) AS last_ts FROM resource_ledger"
            params: list[Any] = []
            if challenge_id:
                sql += " WHERE challenge_id=?"
                params.append(challenge_id)
            sql += " GROUP BY resource_type ORDER BY resource_type"
            by_type: dict[str, Any] = {}
            for r in conn.execute(sql, params):
                by_type[r["resource_type"]] = {"entries": int(r["n"]), "total": round(float(r["total"]), 4), "last_ts": float(r["last_ts"] or 0)}
            total_rows = int(conn.execute("SELECT COUNT(*) FROM resource_ledger" + (" WHERE challenge_id=?" if challenge_id else ""), params).fetchone()[0])
            return {"ok": True, "challenge_id": challenge_id, "entries": total_rows, "by_type": by_type}
        finally:
            conn.close()

    def _legacy_state(self, code: str) -> dict[str, Any]:
        raw = _read_json(self.work / ".tbench-state.json", {}) or {}
        if not isinstance(raw, dict):
            return {}
        return {
            "flags": int((raw.get("flags") or {}).get(code) or 0) if isinstance(raw.get("flags"), dict) else 0,
            "submitted_idx": (raw.get("submitted_idx") or {}).get(code) or [],
            "catalog": (raw.get("catalog") or {}).get(code) or {},
            "started_at": (raw.get("started") or {}).get(code),
            "primitive_at": (raw.get("primitive_at") or {}).get(code),
            "solved_at": (raw.get("solved_at") or {}).get(code),
            "is_completed": bool((raw.get("completed") or {}).get(code)) if isinstance(raw.get("completed"), dict) else False,
        }

    def _legacy_work_items(self, code: str) -> list[dict[str, Any]]:
        return self.planner._legacy_work_items(code)

    def legacy_plan(self, code: str, state_ctx: dict[str, Any] | None = None) -> dict[str, Any]:
        st = self._legacy_state(code)
        ctx = state_ctx or {}
        difficulty = str(ctx.get("difficulty") or (st.get("catalog") or {}).get("difficulty") or "").lower()
        score = float(ctx.get("score") or (st.get("catalog") or {}).get("score") or 0)
        mode = self.auto_team
        threshold = float(os.environ.get("TBENCH_AUTO_TEAM_SCORE") or 600)
        if mode == "off":
            roles: list[str] = []
        elif mode == "hard":
            roles = ["recon"] if (difficulty == "hard" or score >= threshold) else []
        else:
            roles = ["recon", "exploit", "verifier"]
        timeouts = [300] * len(roles)
        return {
            "source": f"legacy_auto_team:{mode}",
            "auto_team": mode,
            "suggested_count": len(roles),
            "roles": roles,
            "timeouts_s": timeouts,
            "note": "shadow view of current legacy start_challenge auto-team behavior",
        }

    @staticmethod
    def _role_for_candidate(cand: dict[str, Any]) -> str:
        nt = str(cand.get("node_type") or "")
        method = str(cand.get("method") or cand.get("method_class") or "")
        if nt in ("entry", "service_relation", "identity", "evidence") or method in (
            "source_disclosure", "network_enum", "template_cve", "binary_vm", "recon",
        ):
            return "recon"
        if cand.get("verification_needed"):
            return "verifier"
        return "exploit"

    @staticmethod
    def _suggested_timeout(role: str, *, difficulty: str, score: float, flags: int, flag_total: int,
                           budget_remaining: float | None) -> int:
        base = {"recon": 300, "exploit": 420, "verifier": 300, "veteran": 900}.get(role, 300)
        if flag_total > 1 and 0 < flags < flag_total:
            base += 180
        if difficulty == "hard" or score >= 500:
            base += 120
        base = max(60, min(900, base))
        if budget_remaining is not None:
            rem = max(0.0, float(budget_remaining))
            if rem <= 0:
                return 0
            if rem <= 60:
                return max(15, int(rem))
            base = min(base, max(60, int(rem - 60)))
        return int(max(15, min(900, base)))

    def diverse_plan(self, code: str, state_ctx: dict[str, Any] | None = None) -> dict[str, Any]:
        ctx = state_ctx or {}
        st = self._legacy_state(code)
        catalog = st.get("catalog") or {}
        difficulty = str(ctx.get("difficulty") or catalog.get("difficulty") or "").lower()
        score = float(ctx.get("score") or catalog.get("score") or 0)
        flags = int(ctx.get("flags", st.get("flags") or 0) or 0)
        raw_total = ctx.get("flag_total", catalog.get("flag_total"))
        try:
            flag_total = int(raw_total) if raw_total is not None and int(raw_total) > 0 else 0
        except Exception:
            flag_total = 0
        budget_rem = ctx.get("budget_remaining_s", ctx.get("remaining_budget_s"))
        budget_rem = float(budget_rem) if budget_rem is not None else None
        summary = self.dag.summary(code)
        uncovered = self.dag.uncovered(code)
        high_unc = [n for n in uncovered.get("nodes", []) if n.get("high_value")]
        simple = (difficulty == "easy" and flag_total <= 1 and flags == 0) or (
            flag_total == 1 and flags == 0 and not high_unc and not self.store.list_objects(challenge_id=code, object_type="hypothesis")
        )
        if simple:
            return {
                "mode": "shadow", "policy": self.policy, "applied": False,
                "recommendation": "main_direct", "suggested_count": 0, "desired_count": 0,
                "roles": [], "selected": [], "skipped": [],
                "reasons": ["simple_task_fast_path_main_direct"],
                "budget_remaining_s": budget_rem,
                "coverage": {"flag_total": summary.get("flag_total"), "coverage_completeness": summary.get("coverage_completeness"),
                             "uncovered_count": uncovered.get("count", 0)},
                "source": "simple_task_policy",
            }
        shadow = self.planner.shadow_plan(code, write=False)
        ranked = shadow.get("ranked_actions", [])
        desired = 1
        if difficulty == "hard" or score >= 500 or flag_total > 1 or flags > 0 or len(high_unc) >= 2:
            desired = 2
        if difficulty == "hard" and (flag_total > 1 or flags > 0 or len(high_unc) >= 3):
            desired = 3
        desired = max(1, min(3, desired, int(ctx.get("max_dispatch", 3) or 3)))
        seen_keys: set[str] = set()
        seen_bind: set[tuple[str, str]] = set()
        selected: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        for cand in ranked:
            key = str(cand.get("repetition_key") or cand.get("method") or cand.get("candidate_id") or "")
            binding = cand.get("binding") if isinstance(cand.get("binding"), dict) else {}
            bkey = (str(binding.get("type") or ""), str(binding.get("id") or ""))
            if key in seen_keys or bkey in seen_bind:
                skipped.append({"candidate_id": cand.get("candidate_id"), "reason": "duplicate_direction_or_binding",
                                "repetition_key": key, "binding": binding})
                continue
            role = self._role_for_candidate(cand)
            timeout = self._suggested_timeout(role, difficulty=difficulty, score=score, flags=flags,
                                              flag_total=flag_total, budget_remaining=budget_rem)
            idx = len(selected) + 1
            dispatch_id = f"shadow-dispatch-{code}-{idx}"
            method = str(cand.get("method") or "")
            worker = {
                "dispatch_id": dispatch_id,
                "challenge_id": code,
                "worker_id": f"shadow-worker-{idx}",
                "role": role,
                "hypothesis_id": str(binding.get("id") or "") if binding.get("type") == "hypothesis" else str(cand.get("hypothesis_id") or ""),
                "goal_id": str(cand.get("goal_id") or (binding.get("id") if binding.get("type") == "goal" else "")),
                "binding": binding,
                "candidate_id": cand.get("candidate_id"),
                "method_class": method,
                "repetition_key": key,
                "dispatch_reason": f"shadow_score={cand.get('score')};source={cand.get('source')};negative={((cand.get('negative_evaluation') or {}).get('decision'))}",
                "expected_gain": cand.get("expected_gain"),
                "score": cand.get("score"),
                "suggested_timeout_s": timeout,
                "started_at": None,
                "finished_at": None,
                "timeout_reason": None,
                "cancel_reason": None,
                "session_id": None,
                "token_usage": None,
                "evidence_delta": None,
                "coverage_delta": None,
                "score_delta": None,
            }
            selected.append(worker)
            seen_keys.add(key)
            seen_bind.add(bkey)
            if len(selected) >= desired:
                break
        reasons: list[str] = []
        if len(selected) < desired:
            reasons.append("limited_distinct_directions")
        if not ranked:
            reasons.append("no_eligible_shadow_candidates")
        return {
            "mode": "shadow", "policy": self.policy, "applied": False,
            "recommendation": "diverse_workers" if selected else "main_direct_or_wait",
            "suggested_count": len(selected), "desired_count": desired,
            "roles": [w["role"] for w in selected],
            "selected": selected, "skipped": skipped,
            "reasons": reasons,
            "budget_remaining_s": budget_rem,
            "coverage": {"flag_total": summary.get("flag_total"), "coverage_completeness": summary.get("coverage_completeness"),
                         "uncovered_count": uncovered.get("count", 0)},
            "source": "shadow_planner",
        }

    def _record_decision(self, code: str, kind: str, action: str, decision_payload: dict[str, Any]) -> tuple[str, str]:
        decision_id = f"sched-{uuid.uuid4().hex[:16]}"
        conn = self.connect()
        try:
            now = _now_iso()
            eid = self._append_event("scheduler_decision_recorded", {
                "decision_id": decision_id, "challenge_id": code, "policy": self.policy,
                "decision_kind": kind, "action": action, "applied": False,
            }, code=code, refs=[decision_id])
            with conn:
                conn.execute(
                    "INSERT INTO scheduler_decisions(decision_id, challenge_id, policy, mode, applied, decision_kind, action, decision_json, created_at, event_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (decision_id, code, self.policy, "shadow", 0, kind, action,
                     json.dumps(_telemetry.sanitize(decision_payload), ensure_ascii=False, separators=(",", ":")), now, eid),
                )
            return decision_id, eid
        finally:
            conn.close()

    def shadow_dispatch(self, code: str, *, policy: str | None = None,
                        state_ctx: dict[str, Any] | None = None, record: bool = False) -> dict[str, Any]:
        pol = str(policy or self.policy).strip().lower()
        if pol not in SUPPORTED_POLICIES:
            return {"ok": False, "error": f"bad_policy:{pol}"}
        old_policy = self.policy
        self.policy = pol
        try:
            legacy = self.legacy_plan(code, state_ctx)
            diverse = self.diverse_plan(code, state_ctx)
        finally:
            self.policy = old_policy
        rol_legacy = sorted(legacy.get("roles", []))
        rol_div = sorted(diverse.get("roles", []))
        would_change = (legacy.get("suggested_count") != diverse.get("suggested_count")
                        or rol_legacy != rol_div
                        or (diverse.get("recommendation") == "main_direct" and legacy.get("suggested_count", 0) > 0))
        plan = {
            "ok": True,
            "schema_version": 1,
            "mode": "shadow",
            "shadow_only": True,
            "applied": False,
            "policy": pol,
            "active_policy": self.policy,
            "challenge_id": code,
            "generated_at": _now_iso(),
            "would_change": would_change,
            "legacy_plan": legacy,
            "diverse_plan": diverse,
            "selected": diverse.get("selected", []),
            "skipped": diverse.get("skipped", []),
            "reasons": diverse.get("reasons", []),
            "required_dispatch_fields": list(REQUIRED_DISPATCH_FIELDS),
            "note": "Python shadow scheduler never dispatches or changes defaults",
        }
        if record:
            did, eid = self._record_decision(code, "shadow_dispatch", diverse.get("recommendation", "shadow"), plan)
            plan["decision_id"] = did
            plan["event_id"] = eid
        return plan

    def evaluate_box(self, code: str, state_ctx: dict[str, Any] | None = None, *,
                     record: bool = False) -> dict[str, Any]:
        ctx = state_ctx or {}
        legacy = self._legacy_state(code)
        catalog = legacy.get("catalog") or {}
        flags = int(ctx.get("flags", legacy.get("flags") or 0) or 0)
        raw_total = ctx.get("flag_total", catalog.get("flag_total"))
        try:
            flag_total = int(raw_total) if raw_total is not None and int(raw_total) > 0 else 0
        except Exception:
            flag_total = 0
        now = float(ctx.get("now") or time.time())
        started_at = ctx.get("started_at", legacy.get("started_at"))
        age_s = float(ctx.get("age_s")) if ctx.get("age_s") is not None else (now - float(started_at) if started_at else 0.0)
        difficulty = str(ctx.get("difficulty") or catalog.get("difficulty") or "medium").lower()
        soft_s = float(ctx.get("tier_soft_deadline_s") or TIER_SOFT_DEFAULT.get(difficulty, 600))
        tier_soft = ctx.get("tier_soft_deadline_reached")
        if tier_soft is None:
            tier_soft = bool(age_s >= soft_s)
        is_completed = bool(ctx.get("is_completed", legacy.get("is_completed") or (flag_total > 0 and flags >= flag_total)))
        solved_at = ctx.get("solved_at", legacy.get("solved_at"))
        completed_grace_s = float(ctx.get("completed_grace_s") or 10)
        within_completed_grace = ctx.get("within_completed_grace")
        if within_completed_grace is None:
            within_completed_grace = bool(solved_at and (now - float(solved_at)) <= completed_grace_s)
        primitive_at = ctx.get("primitive_at", legacy.get("primitive_at"))
        stall_grace_s = float(ctx.get("stall_grace_s") or 900)
        stall_ref = max(float(started_at or 0), float(primitive_at or 0))
        within_stall_grace = ctx.get("within_stall_grace")
        if within_stall_grace is None:
            within_stall_grace = bool((now - stall_ref) <= stall_grace_s)
        # Running high-value step from state store steps.
        running_step = bool(ctx.get("has_running_high_value_step"))
        if not running_step:
            for o in self.store.list_objects(challenge_id=code, object_type="step"):
                p = o.get("payload") or {}
                if o.get("status") == "running" or p.get("status") == "running":
                    running_step = True
                    break
        # Recent verified/supported coverage or feedback progress.
        recent_progress = ctx.get("has_recent_verified_progress")
        if recent_progress is None:
            recent_progress = False
            progress_window = float(ctx.get("progress_window_s") or 900)
            for o in self.store.list_objects(challenge_id=code, object_type="coverage"):
                p = o.get("payload") or {}
                if str(p.get("coverage_state") or "") in ("verified", "supported", "negative_scoped"):
                    ts = _parse_epoch(o.get("updated_at") or o.get("created_at"))
                    if ts is not None and now - ts <= progress_window:
                        recent_progress = bool((p.get("evidence_refs") or []))
                        break
            if not recent_progress:
                for o in self.store.list_objects(challenge_id=code, object_type="hypothesis"):
                    p = o.get("payload") or {}
                    if p.get("feedback_shadow") and p.get("surprise", {}).get("category") in ("unexpected_success", "expected"):
                        ts = _parse_epoch(p.get("feedback_updated_at") or o.get("updated_at"))
                        if ts is not None and now - ts <= progress_window:
                            recent_progress = True
                            break
        # Uncovered high-value goal with traceable evidence or active hypothesis with evidence.
        uncovered_evidence = ctx.get("has_uncovered_goal_with_evidence")
        if uncovered_evidence is None:
            uncovered_evidence = False
            unc = self.dag.uncovered(code)
            for n in unc.get("nodes", []):
                if n.get("high_value"):
                    node = self.store.get_object(n["node_id"])
                    if node and isinstance(node.get("payload"), dict) and (node["payload"].get("evidence_refs") or node.get("evidence_refs")):
                        uncovered_evidence = True
                        break
            if not uncovered_evidence:
                for o in self.store.list_objects(challenge_id=code, object_type="hypothesis"):
                    if str(o.get("status") or "") in _planner.ACTIVE_HYPOTHESIS_STATUSES:
                        p = o.get("payload") or {}
                        if p.get("evidence_refs") or o.get("evidence_refs"):
                            uncovered_evidence = True
                            break
        repeated_low = ctx.get("has_only_repeated_low_information_attempts")
        if repeated_low is None:
            counts: dict[str, int] = {}
            for wi in self._legacy_work_items(code):
                k = str(wi.get("repetition_key") or wi.get("method_class") or "generic")
                counts[k] = counts.get(k, 0) + 1
            repeated_low = bool(counts and max(counts.values()) >= 3 and not uncovered_evidence and not running_step and not recent_progress)
        box = {
            "flags": flags, "flag_total": flag_total, "is_completed": is_completed,
            "platform_deadline_reached": bool(ctx.get("platform_deadline_reached", False)),
            "within_completed_grace": bool(within_completed_grace),
            "has_running_high_value_step": running_step,
            "has_recent_verified_progress": recent_progress,
            "has_uncovered_goal_with_evidence": uncovered_evidence,
            "has_only_repeated_low_information_attempts": bool(repeated_low),
            "tier_soft_deadline_reached": bool(tier_soft),
            "within_stall_grace": bool(within_stall_grace),
            "age_s": age_s,
            "stall_grace_s": stall_grace_s,
        }
        if ctx.get("budget_remaining_s") is not None:
            remaining = float(ctx["budget_remaining_s"])
        elif ctx.get("remaining_budget_s") is not None:
            remaining = float(ctx["remaining_budget_s"])
        else:
            remaining = float(ctx.get("global_budget_remaining_s", os.environ.get("TBENCH_MAX_SECONDS") or 21600))
        decision = should_continue_box(box, {"remaining": remaining})
        decision.update({
            "ok": True, "challenge_id": code, "mode": "shadow", "shadow_only": True,
            "applied": False, "box": box, "remaining_budget_s": remaining,
        })
        if record:
            did, eid = self._record_decision(code, "box_continuation", decision.get("action", "review"), decision)
            decision["decision_id"] = did
            decision["event_id"] = eid
        return decision

    def decision_list(self, challenge_id: str | None = None) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            sql = "SELECT decision_id, challenge_id, policy, mode, applied, decision_kind, action, decision_json, created_at, event_id FROM scheduler_decisions"
            params: list[Any] = []
            if challenge_id:
                sql += " WHERE challenge_id=?"
                params.append(challenge_id)
            sql += " ORDER BY created_at, decision_id"
            out = []
            for r in conn.execute(sql, params):
                d = dict(r)
                try:
                    d["decision"] = json.loads(d.pop("decision_json") or "{}")
                except Exception:
                    d["decision"] = {}
                out.append(d)
            return out
        finally:
            conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Shadow adaptive scheduler + resource ledger")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sd = sub.add_parser("shadow-dispatch")
    sd.add_argument("--challenge", required=True)
    sd.add_argument("--work", default=None)
    sd.add_argument("--db", default=None)
    sd.add_argument("--policy", default=None)
    sd.add_argument("--state-json", default=None)
    sd.add_argument("--record", action="store_true")

    eb = sub.add_parser("evaluate-box")
    eb.add_argument("--challenge", required=True)
    eb.add_argument("--work", default=None)
    eb.add_argument("--db", default=None)
    eb.add_argument("--state-json", default=None)
    eb.add_argument("--record", action="store_true")

    ru = sub.add_parser("record-usage")
    ru.add_argument("--challenge", default="")
    ru.add_argument("--resource-type", required=True)
    ru.add_argument("--amount", type=float, required=True)
    ru.add_argument("--unit", default="")
    ru.add_argument("--source", default="manual")
    ru.add_argument("--meta", default="{}")
    ru.add_argument("--work", default=None)
    ru.add_argument("--db", default=None)

    rs = sub.add_parser("resources")
    rs.add_argument("--challenge", default=None)
    rs.add_argument("--work", default=None)
    rs.add_argument("--db", default=None)

    dl = sub.add_parser("decision-list")
    dl.add_argument("--challenge", default=None)
    dl.add_argument("--work", default=None)
    dl.add_argument("--db", default=None)

    args = ap.parse_args(argv)
    if args.cmd == "record-usage":
        try:
            meta = json.loads(args.meta or "{}")
        except Exception:
            meta = {}
        sch = AdaptiveScheduler(work_dir=args.work, db_path=args.db)
        out = sch.record_usage(args.challenge, args.resource_type, args.amount, unit=args.unit, source=args.source, meta=meta)
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    if args.cmd == "resources":
        sch = AdaptiveScheduler(work_dir=args.work, db_path=args.db)
        print(json.dumps(sch.resource_summary(args.challenge), ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "decision-list":
        sch = AdaptiveScheduler(work_dir=args.work, db_path=args.db)
        print(json.dumps({"ok": True, "decisions": sch.decision_list(args.challenge)}, ensure_ascii=False, indent=1))
        return 0
    if args.cmd in ("shadow-dispatch", "evaluate-box"):
        ctx = {}
        if getattr(args, "state_json", None):
            try:
                ctx = json.loads(args.state_json)
                if not isinstance(ctx, dict):
                    ctx = {}
            except Exception as exc:
                print(json.dumps({"ok": False, "error": f"state-json invalid: {exc}"}, ensure_ascii=False))
                return 1
        sch = AdaptiveScheduler(work_dir=args.work, db_path=args.db, policy=getattr(args, "policy", None))
        if args.cmd == "shadow-dispatch":
            out = sch.shadow_dispatch(args.challenge, policy=args.policy, state_ctx=ctx, record=args.record)
        else:
            out = sch.evaluate_box(args.challenge, ctx, record=args.record)
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
