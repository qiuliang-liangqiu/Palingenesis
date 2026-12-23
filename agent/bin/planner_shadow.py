#!/usr/bin/env python3
"""Phase-1/2 shadow planner feedback + scoped negative memory (no default policy change).

- Hypotheses get prediction / observation / classified surprise (shadow only).
- NegativeMemory stores scoped NegativeResult objects (not Facts).
- `shadow-plan` reads StateStore + CoverageDAG + NegativeResult + legacy work items,
  ranks candidate actions with a simple formula, and NEVER writes plan.json or
  work_items.json or changes scheduling defaults.

CLI:
  python3 bin/planner_shadow.py shadow-plan --challenge a-01 [--write] [--max-chars 16000]
  python3 bin/planner_shadow.py feedback --hypothesis-id ID --actual-outcome TEXT [...]
  python3 bin/planner_shadow.py negative-record --challenge a-01 --method M [...]
  python3 bin/planner_shadow.py negative-list --challenge a-01 [--method M] [--active]
  python3 bin/planner_shadow.py negative-evaluate --challenge a-01 --method M [...]
  python3 bin/planner_shadow.py classify-surprise --expected TEXT --actual TEXT
  python3 bin/planner_shadow.py rebuild|verify [--work DIR]
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import os
import re
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

_BIN_DIR = Path(__file__).resolve().parent
if str(_BIN_DIR) not in sys.path:
    sys.path.insert(0, str(_BIN_DIR))
import state_store as _state  # noqa: E402
import coverage_dag as _dagmod  # noqa: E402
import negative_memory as _negmod  # noqa: E402
import telemetry as _telemetry  # noqa: E402

SURPRISE_CATEGORIES = ("expected", "unexpected_success", "unexpected_failure", "contradiction", "insufficient_observation")
SURPRISE_LEVELS = ("low", "medium", "high")
ACTIVE_HYPOTHESIS_STATUSES = {"proposed", "testing", "pending", "active"}
_SUCCESS_RE = re.compile(r"(?:success|succeed|found|verified|positive|supported|responds?|reachable|\b200\b|\b201\b|\b202\b|\badmin\b|flag\{|access granted|login|shell|\brce\b|works?\b|\bok\b)", re.I)
_FAILURE_RE = re.compile(r"(?:fail|failed|error|denied|forbidden|\b401\b|\b403\b|\b404\b|\b500\b|refused|timeout|not found|no effect|blocked|rejected|unreachable|invalid|negative|no hit|empty)", re.I)
_INSUFFICIENT_RE = re.compile(r"(?:insufficient|no observation|not observed|inconclusive|unknown|pending|no data|n/a|none)", re.I)


def _as_text(v: Any) -> str:
    if isinstance(v, dict):
        for k in ("actual_outcome", "expected_outcome", "outcome", "result", "claim", "text"):
            if k in v:
                return str(v[k])
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    return str(v if v is not None else "")


def _polarity(text: str) -> str:
    if re.search(r"contradict|conflict", text, re.I):
        return "contradiction"
    s = bool(_SUCCESS_RE.search(text))
    f = bool(_FAILURE_RE.search(text))
    if s and not f:
        return "success"
    if f and not s:
        return "failure"
    if s and f:
        # "found no effect" / "success but error" -> contradiction/uncertain
        return "unknown"
    return "unknown"


def classify_surprise(expected_outcome: Any, actual_outcome: Any) -> dict[str, str]:
    expected = _as_text(expected_outcome).strip().lower()
    actual = _as_text(actual_outcome).strip().lower()
    if not actual or _INSUFFICIENT_RE.search(actual):
        return {"category": "insufficient_observation", "level": "low"}
    if re.search(r"contradict|conflict", actual) or re.search(r"contradict|conflict", expected):
        return {"category": "contradiction", "level": "high"}
    if expected and actual and (expected == actual or expected in actual or actual in expected):
        # Exact/containment still respects polarities only if one component conflicts.
        return {"category": "expected", "level": "low"}
    ep = _polarity(expected)
    ap = _polarity(actual)
    if ep == "contradiction" or ap == "contradiction":
        return {"category": "contradiction", "level": "high"}
    if ep == "success" and ap == "failure":
        return {"category": "unexpected_failure", "level": "medium"}
    if ep == "failure" and ap == "success":
        return {"category": "unexpected_success", "level": "medium"}
    if ep == "success" and ap == "success":
        return {"category": "expected", "level": "low"}
    if ep == "failure" and ap == "failure":
        return {"category": "expected", "level": "low"}
    if ep == "unknown" and ap == "failure":
        return {"category": "unexpected_failure", "level": "medium"}
    return {"category": "insufficient_observation", "level": "low"}


def _num(v: Any, default: float) -> float:
    try:
        x = float(v)
        return x if math.isfinite(x) else default
    except Exception:
        return default


def _confidence_num(v: Any, default: float = 0.6) -> float:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return max(0.0, min(1.0, float(v)))
    return {"low": 0.4, "medium": 0.6, "high": 0.8, "verified": 0.95}.get(str(v or "").lower(), default)


class ShadowPlanner:
    def __init__(self, work_dir: str | os.PathLike | None = None, db_path: str | os.PathLike | None = None):
        self.work = Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")
        default_db = os.environ.get("TBENCH_STATE_DB") or os.environ.get("TBENCH_ORCH_DB") or str(self.work / "orchestrator.db")
        self.db_path = Path(db_path or default_db)
        self.store = _state.StateStore(self.work, self.db_path)
        self.dag = _dagmod.CoverageDAG(self.work, self.db_path)
        self.negatives = _negmod.NegativeMemory(self.work, self.db_path)
        self._boot = self._read_boot

    def _read_boot(self, code: str) -> str:
        try:
            raw = json.loads((self.work / "teams" / code / "BOOT.json").read_text(encoding="utf-8"))
            return str((raw or {}).get("boot_id") or "")
        except Exception:
            return ""

    def record_feedback(
        self,
        hypothesis_id: str,
        actual_outcome: Any,
        *,
        expected_outcome: Any = None,
        category: str | None = None,
        level: str | None = None,
        confidence: Any = None,
    ) -> dict[str, Any]:
        obj = self.store.get_object(hypothesis_id)
        if obj is None or obj.get("object_type") != "hypothesis":
            return {"ok": False, "error": f"hypothesis_missing:{hypothesis_id}"}
        payload = copy.deepcopy(obj.get("payload") or {})
        pred = payload.get("prediction")
        if isinstance(pred, dict):
            prediction = dict(pred)
        else:
            prediction = {"expected_outcome": _as_text(pred) if pred else "unknown", "confidence": str(payload.get("confidence") or "medium")}
        if expected_outcome is not None:
            prediction["expected_outcome"] = _as_text(expected_outcome)
        if confidence is not None:
            prediction["confidence"] = str(confidence)
        prediction.setdefault("expected_outcome", "unknown")
        prediction.setdefault("confidence", "medium")
        actual_text = _as_text(actual_outcome)
        if category is not None:
            if category not in SURPRISE_CATEGORIES:
                return {"ok": False, "error": f"bad_surprise_category:{category}"}
            surprise = {"category": category, "level": level or "medium"}
        else:
            surprise = classify_surprise(prediction.get("expected_outcome"), actual_text)
            if level is not None:
                surprise["level"] = level
        if surprise.get("level") not in SURPRISE_LEVELS:
            return {"ok": False, "error": f"bad_surprise_level:{surprise.get('level')}"}
        now = _state._now_iso()
        payload["prediction"] = prediction
        payload["observation"] = {"actual_outcome": _telemetry._redact_string(actual_text, 500), "observed_at": now}
        payload["surprise"] = surprise
        payload["feedback_shadow"] = True
        payload["feedback_updated_at"] = now
        obj["payload"] = payload
        obj["updated_at"] = now
        obj.pop("integrity", None)
        res = self.store.append_object(obj, action="update", expected_revision=self.store._current_revision(hypothesis_id))
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error"), "details": res}
        return {
            "ok": True, "hypothesis_id": hypothesis_id, "revision": res.get("revision"),
            "prediction": prediction, "observation": payload["observation"], "surprise": surprise,
            "shadow_only": True, "ranking_changed": False,
        }

    def _legacy_work_items(self, code: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        try:
            raw = json.loads((self.work / "teams" / code / "work_items.json").read_text(encoding="utf-8"))
            if isinstance(raw, list):
                items.extend([x for x in raw if isinstance(x, dict)])
        except Exception:
            pass
        try:
            conn = sqlite3.connect(str(self.db_path))
            conn.row_factory = sqlite3.Row
            try:
                for r in conn.execute("SELECT data FROM work_items WHERE code=?", (code,)).fetchall():
                    try:
                        o = json.loads(r["data"])
                        if isinstance(o, dict):
                            items.append(o)
                    except Exception:
                        pass
            finally:
                conn.close()
        except Exception:
            pass
        # de-dup by id/objective if both legacy file + sqlite hold the same rows
        seen: set[str] = set()
        out: list[dict[str, Any]] = []
        for it in items:
            k = str(it.get("id") or it.get("work_item_id") or it.get("objective") or it.get("title") or json.dumps(it, sort_keys=True))
            if k in seen:
                continue
            seen.add(k)
            out.append(it)
        return out

    def _repetition(self, code: str, state_objs: list[dict[str, Any]]) -> tuple[Counter, list[dict[str, Any]]]:
        counts: Counter = Counter()
        for wi in self._legacy_work_items(code):
            key = str(wi.get("repetition_key") or wi.get("method_class") or "generic")
            counts[key] += 1
        for obj in state_objs:
            if obj.get("object_type") != "step":
                continue
            p = obj.get("payload") or {}
            key = str(p.get("repetition_key") or p.get("method_class") or p.get("task") or "generic")
            counts[key] += 1
        repeated = [
            {"key": k, "count": int(v), "kind": "direction"}
            for k, v in counts.items() if v >= 2
        ]
        repeated.sort(key=lambda x: (-x["count"], x["key"]))
        return counts, repeated

    @staticmethod
    def _score(expected_gain: float, confidence: float, coverage_value: float,
               cost: float, risk: float, rep_count: int, neg_penalty: float) -> tuple[float, dict[str, float]]:
        risk_penalty = max(0.0, risk) + 0.25 * max(0, rep_count) + max(0.0, neg_penalty)
        denom = max(0.01, max(0.0, cost) + risk_penalty)
        score = (max(0.0, expected_gain) * max(0.0, confidence) * max(0.0, coverage_value)) / denom
        return round(score, 6), {
            "risk_penalty": round(risk_penalty, 4),
            "denominator": round(denom, 4),
            "neg_penalty": round(neg_penalty, 4),
            "repetition_penalty": round(0.25 * max(0, rep_count), 4),
        }

    def _negative_eval(self, code: str, method: str, payload: dict[str, Any], boot: str) -> dict[str, Any]:
        scope = payload.get("scope") if isinstance(payload.get("scope"), dict) else {}
        target = str(scope.get("target") or payload.get("target") or "")
        identity = str(scope.get("identity") or payload.get("identity") or "")
        path = str(scope.get("path") or payload.get("path") or "")
        cond = scope.get("condition") if isinstance(scope.get("condition"), dict) else (
            payload.get("condition") if isinstance(payload.get("condition"), dict) else {}
        )
        return self.negatives.evaluate(
            code, method, target=target, identity=identity, path=path,
            condition=cond, boot_id=str(payload.get("boot_id") or boot),
        )

    def shadow_plan(self, challenge_id: str, *, write: bool = False, max_chars: int = 16000) -> dict[str, Any]:
        code = str(challenge_id or "").strip()
        boot = self._boot(code)
        state_objs = self.store.list_objects(challenge_id=code)
        hypotheses = [o for o in state_objs if o.get("object_type") == "hypothesis"]
        rep_counts, repeated = self._repetition(code, state_objs)
        negatives = self.negatives.list(code, active_only=True)
        cov_summary = self.dag.summary(code)
        unc = self.dag.uncovered(code)
        unfinished = [n for n in unc.get("nodes", []) if n.get("node_type") in ("flag_slot", "goal")][:10]
        candidates: list[dict[str, Any]] = []

        for obj in hypotheses:
            p = obj.get("payload") or {}
            status = str(obj.get("status") or p.get("status") or "proposed")
            if status not in ACTIVE_HYPOTHESIS_STATUSES:
                continue
            hid = obj["object_id"]
            method = str(p.get("method_class") or p.get("method") or "")
            if not method:
                rk = str(p.get("repetition_key") or "")
                method = rk.split("|")[1] if rk.count("|") >= 1 else (rk or "hypothesis")
            rep_key = str(p.get("repetition_key") or method or hid)
            rep_count = max(int(rep_counts.get(rep_key, 0)), int(rep_counts.get(method, 0)))
            gain = _num(p.get("information_gain", p.get("expected_gain")), 0.5)
            conf_raw = p.get("confidence")
            if conf_raw is None and isinstance(p.get("prediction"), dict):
                conf_raw = p["prediction"].get("confidence")
            conf = _confidence_num(conf_raw, 0.6)
            cov_val = _num(p.get("coverage_value"), 1.0)
            cost = _num(p.get("cost_estimate"), 0.3)
            risk = _num(p.get("risk_estimate"), 0.2)
            ne = self._negative_eval(code, method, p, boot)
            score, parts = self._score(gain, conf, cov_val, cost, risk, rep_count, float(ne.get("penalty") or 0.0))
            suppressed = ne.get("decision") == "blocked_scoped"
            candidates.append({
                "candidate_id": f"shadow-hyp-{hid}",
                "source": "hypothesis",
                "binding": {"type": "hypothesis", "id": hid},
                "hypothesis_id": hid,
                "goal_id": str(p.get("goal_id") or ""),
                "method": method,
                "claim": str(p.get("claim") or "")[:240],
                "prediction": p.get("prediction") if isinstance(p.get("prediction"), dict) else str(p.get("prediction") or "")[:240],
                "repetition_key": rep_key,
                "repetition_count": rep_count,
                "expected_gain": round(gain, 4),
                "confidence": round(conf, 4),
                "coverage_value": round(cov_val, 4),
                "estimated_cost": round(cost, 4),
                "risk_estimate": round(risk, 4),
                "score_components": parts,
                "negative_evaluation": {
                    "decision": ne.get("decision"), "effect": ne.get("effect"),
                    "penalty": ne.get("penalty"), "matched_negative_id": ne.get("matched_negative_id"),
                    "retry_allowed": ne.get("retry_allowed"), "reasons": ne.get("reasons", []),
                },
                "suppressed_by_negative": suppressed,
                "score": score,
            })

        for node in unc.get("nodes", []):
            nt = str(node.get("node_type") or "unknown")
            if nt in ("evidence",):
                continue
            nid = node["node_id"]
            methods = node.get("related_methods") or []
            method = str(methods[0]) if methods else nt
            goal_id = str(node.get("goal_id") or "")
            binding = {"type": "goal", "id": goal_id or nid}
            rep_key = method if method else nt
            rep_count = int(rep_counts.get(rep_key, 0))
            high = bool(node.get("high_value"))
            gain = 0.6 if high else 0.35
            conf = 0.5
            cov_val = 1.0 if high else 0.6
            cost, risk = 0.25, 0.2
            ne = self._negative_eval(code, method, {"boot_id": boot}, boot)
            score, parts = self._score(gain, conf, cov_val, cost, risk, rep_count, float(ne.get("penalty") or 0.0))
            candidates.append({
                "candidate_id": f"shadow-gap-{nid}",
                "source": "coverage_gap",
                "binding": binding,
                "goal_id": goal_id,
                "coverage_node_id": nid,
                "node_type": nt,
                "coverage_state": node.get("coverage_state"),
                "flag_index": node.get("flag_index"),
                "method": method,
                "prediction": f"advance coverage node {nid} ({nt}, {node.get('coverage_state')})",
                "repetition_key": rep_key,
                "repetition_count": rep_count,
                "expected_gain": gain,
                "confidence": conf,
                "coverage_value": cov_val,
                "estimated_cost": cost,
                "risk_estimate": risk,
                "score_components": parts,
                "negative_evaluation": {
                    "decision": ne.get("decision"), "effect": ne.get("effect"),
                    "penalty": ne.get("penalty"), "matched_negative_id": ne.get("matched_negative_id"),
                    "retry_allowed": ne.get("retry_allowed"), "reasons": ne.get("reasons", []),
                },
                "suppressed_by_negative": ne.get("decision") == "blocked_scoped",
                "next_actions": node.get("next_actions") or [],
                "score": score,
            })

        candidates.sort(key=lambda c: (-float(c.get("score") or 0.0), str(c.get("candidate_id") or "")))
        eligible = [c for c in candidates if not c["suppressed_by_negative"]][:5]
        suppressed_actions = [c for c in candidates if c["suppressed_by_negative"]][:5]

        plan: dict[str, Any] = {
            "ok": True,
            "schema_version": 1,
            "mode": "shadow",
            "shadow_only": True,
            "ranking_changed": False,
            "policy": {
                "formula": "ExpectedGain * Confidence * CoverageValue / (EstimatedCost + RiskPenalty)",
                "feature_flag": "TBENCH_PLANNER_FEEDBACK",
                "flag_default": 0,
                "affects_current_planner": False,
            },
            "generated_at": _state._now_iso(),
            "challenge_id": code,
            "boot_id": boot,
            "coverage": {
                "flag_total": cov_summary.get("flag_total"),
                "flag_total_state": cov_summary.get("flag_total_state"),
                "known_flag_slots": cov_summary.get("known_flag_slots", []),
                "coverage_completeness": cov_summary.get("coverage_completeness"),
                "node_count": cov_summary.get("node_count", 0),
                "unknown_count": cov_summary.get("unknown_count", 0),
                "stale_count": cov_summary.get("stale_count", 0),
                "negative_scoped_count": cov_summary.get("negative_scoped_count", 0),
                "uncovered_count": unc.get("count", 0),
            },
            "unfinished_goals": unfinished,
            "hypotheses": [
                {
                    "hypothesis_id": o["object_id"], "status": o.get("status"),
                    "claim": str((o.get("payload") or {}).get("claim") or "")[:240],
                    "prediction": (o.get("payload") or {}).get("prediction"),
                    "falsification": str((o.get("payload") or {}).get("falsification") or "")[:240],
                    "repetition_key": str((o.get("payload") or {}).get("repetition_key") or ""),
                    "information_gain": (o.get("payload") or {}).get("information_gain"),
                    "cost_estimate": (o.get("payload") or {}).get("cost_estimate"),
                    "risk_estimate": (o.get("payload") or {}).get("risk_estimate"),
                }
                for o in hypotheses[:10]
            ],
            "negative_results": [
                {
                    "negative_id": n.get("negative_id"), "method": n.get("method"),
                    "target": n.get("target"), "identity": n.get("identity"), "path": n.get("path"),
                    "condition": n.get("condition"), "boot_id": n.get("boot_id"),
                    "result": n.get("result"), "confidence": n.get("confidence"),
                    "attempt_count": n.get("attempt_count"), "expires_at": n.get("expires_at"),
                }
                for n in negatives[:10]
            ],
            "repeated_directions": repeated[:10],
            "ranked_actions": eligible,
            "suppressed_actions": suppressed_actions,
            "candidate_count": len(candidates),
            "truncated": False,
        }
        plan = self._fit_plan(plan, max_chars)
        if write:
            out = self.work / "telemetry" / "planner-shadow.json"
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                tmp = out.with_name(f".{out.name}.{os.getpid()}.tmp")
                tmp.write_text(json.dumps(plan, ensure_ascii=False), encoding="utf-8")
                os.replace(tmp, out)
            except Exception:
                pass
        return plan

    @staticmethod
    def _fit_plan(plan: dict[str, Any], max_chars: int) -> dict[str, Any]:
        def size() -> int:
            return len(json.dumps(plan, ensure_ascii=False, separators=(",", ":")))
        if size() <= max_chars:
            return plan
        plan["truncated"] = True
        for key in ("ranked_actions", "hypotheses", "unfinished_goals", "negative_results", "repeated_directions", "suppressed_actions"):
            while plan.get(key) and size() > max_chars:
                cur = plan[key]
                plan[key] = cur[: max(0, len(cur) // 2)] if len(cur) > 1 else []
            if size() <= max_chars:
                return plan
        for key in ("suppressed_actions", "repeated_directions", "negative_results", "unfinished_goals", "hypotheses", "ranked_actions"):
            if key in plan:
                plan[key] = []
            if size() <= max_chars:
                return plan
        for key in ("suppressed_actions", "repeated_directions", "negative_results", "unfinished_goals", "hypotheses", "ranked_actions"):
            plan.pop(key, None)
            if size() <= max_chars:
                return plan
        # Extreme small max_chars: return a compact, still parseable shadow header.
        return {
            "ok": True, "schema_version": 1, "mode": "shadow",
            "shadow_only": True, "ranking_changed": False,
            "truncated": True, "challenge_id": plan.get("challenge_id", ""),
            "policy": {"flag_default": 0, "affects_current_planner": False},
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Shadow planner feedback + scoped NegativeResult")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("shadow-plan")
    sp.add_argument("--challenge", required=True)
    sp.add_argument("--work", default=None)
    sp.add_argument("--db", default=None)
    sp.add_argument("--write", action="store_true")
    sp.add_argument("--max-chars", type=int, default=16000)

    fb = sub.add_parser("feedback")
    fb.add_argument("--work", default=None)
    fb.add_argument("--db", default=None)
    fb.add_argument("--hypothesis-id", required=True)
    fb.add_argument("--actual-outcome", required=True)
    fb.add_argument("--expected-outcome", default=None)
    fb.add_argument("--category", default=None)
    fb.add_argument("--level", default=None)
    fb.add_argument("--confidence", default=None)

    nr = sub.add_parser("negative-record")
    nr.add_argument("--work", default=None)
    nr.add_argument("--db", default=None)
    nr.add_argument("--challenge", required=True)
    nr.add_argument("--method", required=True)
    nr.add_argument("--target", default="")
    nr.add_argument("--identity", default="")
    nr.add_argument("--path", default="")
    nr.add_argument("--condition", default="{}")
    nr.add_argument("--boot", default=None)
    nr.add_argument("--result", default="no_effect")
    nr.add_argument("--confidence", default="low")
    nr.add_argument("--evidence-ref", action="append", default=[])
    nr.add_argument("--attempt-count", type=int, default=1)
    nr.add_argument("--expires-at", default=None)
    nr.add_argument("--decay-policy", default="time_and_condition")
    nr.add_argument("--retry-policy", default="require_new_condition")
    nr.add_argument("--negative-id", default=None)

    nd = sub.add_parser("negative-record-dead-end")
    nd.add_argument("--work", default=None)
    nd.add_argument("--db", default=None)
    nd.add_argument("--challenge", required=True)
    nd.add_argument("--method", required=True)
    nd.add_argument("--target", default="")
    nd.add_argument("--identity", default="")
    nd.add_argument("--path", default="")
    nd.add_argument("--condition", default="{}")
    nd.add_argument("--boot", default=None)
    nd.add_argument("--evidence-ref", action="append", default=[])
    nd.add_argument("--attempt-count", type=int, default=1)

    nl = sub.add_parser("negative-list")
    nl.add_argument("--work", default=None)
    nl.add_argument("--db", default=None)
    nl.add_argument("--challenge", default=None)
    nl.add_argument("--method", default=None)
    nl.add_argument("--active", action="store_true")

    ne = sub.add_parser("negative-evaluate")
    ne.add_argument("--work", default=None)
    ne.add_argument("--db", default=None)
    ne.add_argument("--challenge", required=True)
    ne.add_argument("--method", required=True)
    ne.add_argument("--target", default="")
    ne.add_argument("--identity", default="")
    ne.add_argument("--path", default="")
    ne.add_argument("--condition", default="{}")
    ne.add_argument("--boot-id", default=None)
    ne.add_argument("--new-positive-evidence", action="store_true")
    ne.add_argument("--override-reason", default="")

    cs = sub.add_parser("classify-surprise")
    cs.add_argument("--expected", default="")
    cs.add_argument("--actual", default="")

    for name in ("rebuild", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--work", default=None)
        p.add_argument("--db", default=None)

    args = ap.parse_args(argv)
    if args.cmd == "classify-surprise":
        print(json.dumps(classify_surprise(args.expected, args.actual), ensure_ascii=False))
        return 0
    if args.cmd in ("negative-record", "negative-record-dead-end"):
        try:
            cond = json.loads(args.condition or "{}")
            if not isinstance(cond, dict):
                raise ValueError("condition must be object")
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"condition JSON: {exc}"}, ensure_ascii=False))
            return 1
        nm = _negmod.NegativeMemory(work_dir=args.work, db_path=args.db)
        if args.cmd == "negative-record-dead-end":
            out = nm.record_dead_end(args.challenge, args.method, target=args.target, identity=args.identity,
                                     path=args.path, condition=cond, boot_id=args.boot,
                                     evidence_refs=args.evidence_ref, attempt_count=args.attempt_count)
        else:
            out = nm.record(args.challenge, args.method, target=args.target, identity=args.identity,
                            path=args.path, condition=cond, boot_id=args.boot, result=args.result,
                            confidence=args.confidence, evidence_refs=args.evidence_ref,
                            attempt_count=args.attempt_count, expires_at=args.expires_at,
                            decay_policy=args.decay_policy, retry_policy=args.retry_policy,
                            negative_id=args.negative_id)
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    if args.cmd == "negative-list":
        nm = _negmod.NegativeMemory(work_dir=args.work, db_path=args.db)
        out = {"ok": True, "negatives": nm.list(args.challenge, args.method, active_only=args.active)}
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "negative-evaluate":
        try:
            cond = json.loads(args.condition or "{}")
            if not isinstance(cond, dict):
                raise ValueError("condition must be object")
        except Exception as exc:
            print(json.dumps({"ok": False, "error": f"condition JSON: {exc}"}, ensure_ascii=False))
            return 1
        nm = _negmod.NegativeMemory(work_dir=args.work, db_path=args.db)
        out = nm.evaluate(args.challenge, args.method, target=args.target, identity=args.identity,
                          path=args.path, condition=cond, boot_id=args.boot_id or "",
                          new_positive_evidence=args.new_positive_evidence,
                          override_reason=args.override_reason)
        out["ok"] = True
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0
    if args.cmd == "feedback":
        sp_obj = ShadowPlanner(work_dir=args.work, db_path=args.db)
        out = sp_obj.record_feedback(args.hypothesis_id, args.actual_outcome,
                                     expected_outcome=args.expected_outcome, category=args.category,
                                     level=args.level, confidence=args.confidence)
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    if args.cmd == "shadow-plan":
        sp_obj = ShadowPlanner(work_dir=args.work, db_path=args.db)
        out = sp_obj.shadow_plan(args.challenge, write=args.write, max_chars=max(500, int(args.max_chars)))
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    if args.cmd in ("rebuild", "verify"):
        sp_obj = ShadowPlanner(work_dir=args.work, db_path=args.db)
        out = sp_obj.store.rebuild() if args.cmd == "rebuild" else sp_obj.store.verify()
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok") else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
