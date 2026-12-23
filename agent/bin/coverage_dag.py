#!/usr/bin/env python3
"""Minimal Coverage DAG over the Phase-1 State Store (SQLite adjacency + legacy view).

Nodes are `coverage` state objects; edges are `relations` on those objects and
are projected into `coverage_edges`.  No graph database is required.

CLI:
  python3 bin/coverage_dag.py init --challenge a-01 [--work DIR]
  python3 bin/coverage_dag.py summary --challenge a-01
  python3 bin/coverage_dag.py uncovered --challenge a-01
  python3 bin/coverage_dag.py legacy-view --challenge a-01 [--write --out FILE]
  python3 bin/coverage_dag.py nodes --challenge a-01
  python3 bin/coverage_dag.py rollup --challenge a-01
  python3 bin/coverage_dag.py stale --challenge a-01 --boot BOOT_ID
  python3 bin/coverage_dag.py rebuild [--work DIR]
  python3 bin/coverage_dag.py verify [--work DIR]
"""
from __future__ import annotations

import argparse
import copy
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
import state_store as _state  # noqa: E402
import telemetry as _telemetry  # noqa: E402

StateStore = _state.StateStore
COVERAGE_NODE_TYPES = _state.COVERAGE_NODE_TYPES
COVERAGE_STATES = _state.COVERAGE_STATES
COVERAGE_EDGE_RELATIONS = _state.COVERAGE_EDGE_RELATIONS
_UNSET = object()
ROLLUP_RELATIONS = {
    "HAS_FLAG", "HAS_GOAL", "REQUIRES_ENTRY", "USES_IDENTITY",
    "CONNECTS_SERVICE", "SUPPORTS_PATH", "DEPENDS_ON",
}
LEGACY_NODE_PRIORITY = [
    "flag_slot", "goal", "exploit_path", "entry", "service_relation",
    "identity", "evidence", "unknown", "challenge",
]


def _stable_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p) for p in parts)
    return f"cov-{prefix}-{hashlib.sha1(raw.encode('utf-8')).hexdigest()[:12]}"


def _now_iso() -> str:
    return _state._now_iso()


def _read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.append(obj)
            except Exception:
                continue
    except Exception:
        pass
    return out


def _payload_extra(extra: dict[str, Any] | None) -> dict[str, Any]:
    return dict(extra or {})


def _fact_node_type(kind: str) -> str:
    k = (kind or "").strip().lower()
    if k in ("host", "service"):
        return "service_relation"
    if k in ("cred", "identity", "auth"):
        return "identity"
    if k in ("endpoint", "source", "oracle", "primitive"):
        return "entry"
    if k in ("vuln", "finding", "loot"):
        return "exploit_path"
    if k == "dead_end":
        return "unknown"
    return "unknown"


def _fact_state(row: dict[str, Any]) -> str:
    status = str(row.get("status") or "observed").lower()
    if row.get("kind") == "dead_end" or row.get("claim_type") == "negative_observation":
        return "negative_scoped"
    if status == "verified":
        return "verified"
    if status in ("confirmed", "corroborated"):
        return "supported"
    if status == "observed":
        return "checked"
    if status == "suspected":
        return "planned"
    if status == "retracted":
        return "stale"
    return "checked"


class CoverageDAG:
    def __init__(self, work_dir: str | os.PathLike | None = None, db_path: str | os.PathLike | None = None):
        self.work = Path(work_dir or os.environ.get("TBENCH_WORK_DIR") or "/work")
        default_db = os.environ.get("TBENCH_STATE_DB") or os.environ.get("TBENCH_ORCH_DB") or str(self.work / "orchestrator.db")
        self.db_path = Path(db_path or default_db)
        self.store = StateStore(self.work, self.db_path)

    def _boot(self, code: str) -> str:
        raw = _read_json(self.work / "teams" / code / "BOOT.json", {})
        return str((raw or {}).get("boot_id") or "")

    def _conn(self) -> sqlite3.Connection:
        return self.store.connect()

    def _rev(self, node_id: str) -> int | None:
        return self.store._current_revision(node_id)

    def upsert_node(
        self,
        code: str,
        node_type: str,
        *,
        node_id: str | None = None,
        coverage_state: str | None = None,
        boot_id: str | None = None,
        goal_id: str | None = None,
        flag_index: Any = _UNSET,
        evidence_refs: list[str] | None = None,
        related_methods: list[str] | None = None,
        next_actions: list[str] | None = None,
        relations: list[dict[str, str]] | None = None,
        source: dict[str, Any] | None = None,
        payload_extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if node_type not in COVERAGE_NODE_TYPES:
            return {"ok": False, "error": f"bad_node_type:{node_type}"}
        if coverage_state is not None and coverage_state not in COVERAGE_STATES:
            return {"ok": False, "error": f"bad_coverage_state:{coverage_state}"}
        oid = node_id or f"cov-{node_type[:4]}-{uuid.uuid4().hex[:12]}"
        existing = self.store.get_object(oid)
        if existing is not None and existing.get("object_type") != "coverage":
            return {"ok": False, "error": f"object_not_coverage:{oid}"}
        if existing:
            payload = copy.deepcopy(existing.get("payload") or {})
            state = coverage_state if coverage_state is not None else str(payload.get("coverage_state") or "unknown")
            if boot_id is None:
                boot_id = str(existing.get("boot_id") or "")
            if goal_id is None:
                goal_id = str(payload.get("goal_id") or "")
            if evidence_refs is None:
                evidence_refs = list(existing.get("evidence_refs") or [])
            if related_methods is None:
                related_methods = list(payload.get("related_methods") or [])
            if next_actions is None:
                next_actions = list(payload.get("next_actions") or [])
            if relations is None:
                relations = copy.deepcopy(existing.get("relations") or [])
            if source is None:
                source = copy.deepcopy(existing.get("source") or {"actor": "system", "kind": "coverage_dag"})
            payload["node_type"] = node_type
            payload["coverage_state"] = state
            payload["goal_id"] = str(goal_id or "")
            if flag_index is not _UNSET:
                if flag_index is None:
                    payload.pop("flag_index", None)
                else:
                    payload["flag_index"] = int(flag_index)
            payload["related_methods"] = list(related_methods or [])
            payload["evidence_refs"] = list(evidence_refs or [])
            payload["next_actions"] = list(next_actions or [])
            payload.setdefault("parent_ids", [])
            payload.setdefault("children_ids", [])
            payload.update(_payload_extra(payload_extra))
            created_at = str(existing.get("created_at") or _now_iso())
            updated_at = str(existing.get("updated_at") or created_at)
        else:
            state = coverage_state or "unknown"
            payload = {
                "node_type": node_type,
                "coverage_state": state,
                "goal_id": str(goal_id or ""),
                "related_methods": list(related_methods or []),
                "evidence_refs": list(evidence_refs or []),
                "next_actions": list(next_actions or []),
                "parent_ids": [],
                "children_ids": [],
            }
            if flag_index is not _UNSET and flag_index is not None:
                payload["flag_index"] = int(flag_index)
            payload.update(_payload_extra(payload_extra))
            boot_id = str(boot_id if boot_id is not None else self._boot(code))
            relations = copy.deepcopy(relations or [])
            source = source or {"actor": "system", "kind": "coverage_dag"}
            created_at = _now_iso()
            updated_at = created_at
        raw = {
            "schema_version": _state.SCHEMA_VERSION,
            "object_id": oid,
            "object_type": "coverage",
            "status": state,
            "created_at": created_at,
            "updated_at": updated_at,
            "challenge_id": str(code or (existing or {}).get("challenge_id") or ""),
            "boot_id": str(boot_id or ""),
            "source": source,
            "relations": relations or [],
            "evidence_refs": list(evidence_refs or []),
            "payload": payload,
        }
        env, errors = _state.normalize_envelope(raw, work=self.work, default_source={"actor": "system", "kind": "coverage_dag"})
        if errors or env is None:
            return {"ok": False, "error": "invalid_coverage_envelope", "errors": errors}
        if existing is not None:
            if env["integrity"]["content_hash"] == existing.get("integrity", {}).get("content_hash"):
                return {"ok": True, "unchanged": True, "object_id": oid, "revision": self._rev(oid), "coverage_state": state}
            env["updated_at"] = _now_iso()
            env["integrity"]["content_hash"] = _state.compute_content_hash(env)
            res = self.store.append_object(env, action="update", expected_revision=self._rev(oid))
        else:
            res = self.store.append_object(env, action="create")
        if res.get("ok"):
            return {"ok": True, "unchanged": False, "action": res.get("action"), "object_id": oid,
                    "revision": res.get("revision"), "coverage_state": state}
        return res

    def update_state(self, node_id: str, new_state: str, *, payload_extra: dict[str, Any] | None = None) -> dict[str, Any]:
        if new_state not in COVERAGE_STATES:
            return {"ok": False, "error": f"bad_coverage_state:{new_state}"}
        obj = self.store.get_object(node_id)
        if obj is None or obj.get("object_type") != "coverage":
            return {"ok": False, "error": f"coverage_node_missing:{node_id}"}
        payload = copy.deepcopy(obj.get("payload") or {})
        if payload.get("coverage_state") == new_state and not payload_extra:
            return {"ok": True, "unchanged": True, "object_id": node_id}
        payload["coverage_state"] = new_state
        if payload_extra:
            payload.update(payload_extra)
        obj["status"] = new_state
        obj["payload"] = payload
        obj["updated_at"] = _now_iso()
        obj.pop("integrity", None)
        res = self.store.append_object(obj, action="update", expected_revision=self._rev(node_id))
        if res.get("ok"):
            res["coverage_state"] = new_state
        return res

    def add_edge(self, src_id: str, dst_id: str, relation: str) -> dict[str, Any]:
        if relation not in COVERAGE_EDGE_RELATIONS:
            return {"ok": False, "error": f"bad_relation:{relation}"}
        src = self.store.get_object(src_id)
        dst = self.store.get_object(dst_id)
        if src is None or src.get("object_type") != "coverage":
            return {"ok": False, "error": f"source_missing:{src_id}"}
        if dst is None or dst.get("object_type") != "coverage":
            return {"ok": False, "error": f"target_missing:{dst_id}"}
        rels = list(src.get("relations") or [])
        entry = {"relation": relation, "target_id": dst_id}
        if entry in rels:
            return {"ok": True, "unchanged": True}
        rels.append(entry)
        src["relations"] = rels
        src["updated_at"] = _now_iso()
        src.pop("integrity", None)
        res = self.store.append_object(src, action="update", expected_revision=self._rev(src_id))
        if res.get("ok"):
            res["unchanged"] = False
        return res

    def neighbors(self, node_id: str, direction: str = "both") -> list[dict[str, Any]]:
        conn = self._conn()
        try:
            out: list[dict[str, Any]] = []
            if direction in ("out", "both"):
                for r in conn.execute("SELECT dst_id, relation FROM coverage_edges WHERE src_id=? ORDER BY dst_id, relation", (node_id,)):
                    out.append({"direction": "out", "relation": r["relation"], "object_id": r["dst_id"]})
            if direction in ("in", "both"):
                for r in conn.execute("SELECT src_id, relation FROM coverage_edges WHERE dst_id=? ORDER BY src_id, relation", (node_id,)):
                    out.append({"direction": "in", "relation": r["relation"], "object_id": r["src_id"]})
            return out
        finally:
            conn.close()

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        obj = self.store.get_object(node_id)
        if obj is None or obj.get("object_type") != "coverage":
            return obj
        copy_obj = copy.deepcopy(obj)
        payload = copy_obj.setdefault("payload", {})
        payload["parent_ids"] = sorted({n["object_id"] for n in self.neighbors(node_id, "in")})
        payload["children_ids"] = sorted({n["object_id"] for n in self.neighbors(node_id, "out")})
        return copy_obj

    def list_nodes(self, code: str) -> list[dict[str, Any]]:
        return self.store.list_objects(challenge_id=code, object_type="coverage")

    def _children_states(self, code: str) -> tuple[dict[str, list[str]], dict[str, dict[str, Any]]]:
        nodes = {n["object_id"]: n for n in self.list_nodes(code)}
        conn = self._conn()
        try:
            edges = [dict(r) for r in conn.execute("SELECT src_id, dst_id, relation FROM coverage_edges WHERE challenge_id=? OR src_id IN (SELECT object_id FROM coverage_nodes WHERE challenge_id=?)", (code, code))]
        finally:
            conn.close()
        children: dict[str, list[str]] = {}
        for e in edges:
            if e["relation"] in ROLLUP_RELATIONS and e["src_id"] in nodes and e["dst_id"] in nodes:
                children.setdefault(e["src_id"], []).append(e["dst_id"])
        return children, nodes

    @staticmethod
    def _derive_parent_state(child_states: list[str]) -> str:
        if not child_states:
            return "unknown"
        if any(s == "contradicted" for s in child_states):
            return "contradicted"
        if all(s == "verified" for s in child_states):
            return "verified"
        if all(s in ("verified", "supported") for s in child_states):
            return "supported"
        if all(s in ("verified", "supported", "negative_scoped") for s in child_states):
            return "supported" if any(s in ("verified", "supported") for s in child_states) else "negative_scoped"
        if any(s == "stale" for s in child_states) and not any(s in ("verified", "supported", "contradicted") for s in child_states):
            return "stale"
        if all(s == "stale" for s in child_states):
            return "stale"
        if any(s in ("verified", "supported", "checked", "negative_scoped", "contradicted", "stale") for s in child_states):
            return "checked"
        if any(s == "planned" for s in child_states):
            return "planned"
        return "unknown"

    def rollup_states(self, code: str) -> dict[str, Any]:
        children, nodes = self._children_states(code)
        errors: list[str] = []
        updated: list[str] = []
        # DFS postorder; explicit cycle detection.
        state_cache: dict[str, str] = {}
        visiting: set[str] = set()
        done: set[str] = set()

        def visit(nid: str) -> None:
            if nid in done:
                return
            if nid in visiting:
                errors.append(f"cycle_at:{nid}")
                return
            visiting.add(nid)
            for ch in children.get(nid, []):
                visit(ch)
            visiting.remove(nid)
            done.add(nid)
            # Do not roll up challenge/evidence/unknown nodes; they are explicit.
            node = nodes.get(nid)
            if not node:
                return
            ntype = str((node.get("payload") or {}).get("node_type") or "")
            if ntype in ("challenge", "evidence", "unknown"):
                return
            chs = [state_cache.get(ch, str((nodes.get(ch, {}).get("payload") or {}).get("coverage_state") or "unknown")) for ch in children.get(nid, [])]
            if not chs:
                return
            derived = self._derive_parent_state(chs)
            current = str((node.get("payload") or {}).get("coverage_state") or "unknown")
            state_cache[nid] = derived
            if derived != current:
                res = self.update_state(nid, derived)
                if res.get("ok"):
                    updated.append(nid)
                else:
                    errors.append(f"update_failed:{nid}:{res.get('error')}")

        for nid in list(nodes.keys()):
            visit(nid)
        return {"ok": not errors, "challenge_id": code, "updated": sorted(updated), "errors": errors}

    def mark_boot_stale(self, code: str, current_boot: str, *, propagate: bool = True) -> dict[str, Any]:
        nodes = self.list_nodes(code)
        stale: list[str] = []
        for node in nodes:
            payload = node.get("payload") or {}
            if payload.get("coverage_state") == "stale":
                continue
            fresh = _state.is_fresh_for_boot(node, current_boot, allow_environment_independent=True)
            if not fresh:
                res = self.update_state(node["object_id"], "stale")
                if res.get("ok") and not res.get("unchanged"):
                    stale.append(node["object_id"])
        rollup = self.rollup_states(code) if propagate else {"ok": True, "updated": [], "errors": []}
        return {"ok": rollup.get("ok", True), "challenge_id": code, "current_boot": current_boot, "stale_updated": sorted(stale), "rollup": rollup}

    def summary(self, code: str) -> dict[str, Any]:
        nodes = self.list_nodes(code)
        by_type: dict[str, int] = {}
        by_state: dict[str, int] = {}
        slots: list[dict[str, Any]] = []
        challenge_payload: dict[str, Any] = {}
        for node in nodes:
            p = node.get("payload") or {}
            nt = str(p.get("node_type") or "unknown")
            st = str(p.get("coverage_state") or "unknown")
            by_type[nt] = by_type.get(nt, 0) + 1
            by_state[st] = by_state.get(st, 0) + 1
            if nt == "challenge":
                challenge_payload = p
            if nt == "flag_slot":
                slots.append({"node_id": node["object_id"], "flag_index": p.get("flag_index"), "coverage_state": st})
        slots.sort(key=lambda x: (x["flag_index"] is None, x["flag_index"] if x["flag_index"] is not None else 10**9, x["node_id"]))
        flag_total = challenge_payload.get("flag_total")
        flag_total_state = str(challenge_payload.get("flag_total_state") or ("known" if isinstance(flag_total, int) and flag_total > 0 else "unknown"))
        known_slots = [s["flag_index"] for s in slots if s["flag_index"] is not None]
        if flag_total_state != "known" or not isinstance(flag_total, int) or flag_total <= 0:
            completeness = "unknown"
        elif not slots:
            completeness = "unknown"
        elif any(s["coverage_state"] == "contradicted" for s in slots):
            completeness = "contradicted"
        elif any(s["coverage_state"] == "stale" for s in slots):
            completeness = "stale"
        elif all(s["coverage_state"] in ("verified", "supported", "negative_scoped") for s in slots):
            completeness = "complete"
        elif any(s["coverage_state"] in ("verified", "supported", "checked", "negative_scoped") for s in slots):
            completeness = "partial"
        else:
            completeness = "unknown"
        return {
            "ok": True,
            "challenge_id": code,
            "flag_total": flag_total if isinstance(flag_total, int) and flag_total > 0 else None,
            "flag_total_state": flag_total_state,
            "known_flag_slots": sorted(known_slots),
            "flag_slots": slots,
            "verified_slots": sum(1 for s in slots if s["coverage_state"] == "verified"),
            "coverage_completeness": completeness,
            "node_count": len(nodes),
            "by_type": dict(sorted(by_type.items())),
            "by_state": dict(sorted(by_state.items())),
            "unknown_count": sum(1 for n in nodes if (n.get("payload") or {}).get("coverage_state") in ("unknown", "planned")),
            "stale_count": sum(1 for n in nodes if (n.get("payload") or {}).get("coverage_state") == "stale"),
            "negative_scoped_count": sum(1 for n in nodes if (n.get("payload") or {}).get("coverage_state") == "negative_scoped"),
        }

    def uncovered(self, code: str) -> dict[str, Any]:
        nodes = self.list_nodes(code)
        rank = {t: i for i, t in enumerate(LEGACY_NODE_PRIORITY)}
        out: list[dict[str, Any]] = []
        for node in nodes:
            p = node.get("payload") or {}
            st = str(p.get("coverage_state") or "unknown")
            if st not in ("unknown", "planned", "stale"):
                continue
            nt = str(p.get("node_type") or "unknown")
            if nt == "challenge":
                continue
            out.append({
                "node_id": node["object_id"], "node_type": nt, "coverage_state": st,
                "goal_id": p.get("goal_id") or "", "flag_index": p.get("flag_index"),
                "related_methods": p.get("related_methods") or [],
                "next_actions": p.get("next_actions") or [],
                "high_value": nt in ("flag_slot", "goal"),
            })
        out.sort(key=lambda x: (0 if x["high_value"] else 1, rank.get(x["node_type"], 99), x["flag_index"] is None, x["flag_index"] if x["flag_index"] is not None else 10**9, x["node_id"]))
        return {"ok": True, "challenge_id": code, "count": len(out), "nodes": out}

    def legacy_view(self, code: str) -> dict[str, Any]:
        nodes = self.list_nodes(code)
        methods: dict[str, dict[str, Any]] = {}
        rank = {"unknown": 0, "covered": 1, "positive": 2}
        for node in nodes:
            p = node.get("payload") or {}
            st = str(p.get("coverage_state") or "unknown")
            mlist = p.get("related_methods")
            if not isinstance(mlist, list) or not mlist:
                method = p.get("method")
                mlist = [method] if isinstance(method, str) and method else []
            for m in mlist:
                if not isinstance(m, str) or not m:
                    continue
                e = methods.setdefault(m, {"status": "unknown", "tries": 0, "fails": 0, "finds": 0})
                if st in ("verified", "supported"):
                    if rank["positive"] > rank.get(e["status"], 0):
                        e["status"] = "positive"
                    e["finds"] = max(int(e.get("finds") or 0), 1)
                elif st == "negative_scoped":
                    e["negative_scoped"] = True
                    e["scopes"] = sorted(set(e.get("scopes") or []) | {node["object_id"]})
                    e["fails"] = max(int(e.get("fails") or 0), 1)
                    if rank["covered"] > rank.get(e["status"], 0):
                        e["status"] = "covered"
                elif st in ("checked", "planned", "contradicted", "stale"):
                    if rank["covered"] > rank.get(e["status"], 0):
                        e["status"] = "covered"
                else:
                    if e["status"] not in ("covered", "positive"):
                        e["status"] = "unknown"
                e["dag_state"] = sorted(set(e.get("dag_state") or []) | {st})
        # Never emit legacy status="blocked" from negative_scoped; scope stays explicit above.
        return {
            "updated": time.time(),
            "methods": dict(sorted(methods.items())),
            "legacy_source": "coverage_dag_v1",
        }

    def _read_legacy_work_items(self, code: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        file_items = _read_json(self.work / "teams" / code / "work_items.json", [])
        if isinstance(file_items, list):
            items.extend([x for x in file_items if isinstance(x, dict)])
        # Legacy sqlite work_items table (if present) is merged only when file is empty.
        if not items:
            try:
                conn = sqlite3.connect(str(self.db_path))
                conn.row_factory = sqlite3.Row
                try:
                    rows = conn.execute("SELECT data FROM work_items WHERE code=?", (code,)).fetchall()
                    for r in rows:
                        try:
                            obj = json.loads(r["data"])
                            if isinstance(obj, dict):
                                items.append(obj)
                        except Exception:
                            pass
                finally:
                    conn.close()
            except Exception:
                pass
        return items

    def upsert_edge_if_nodes(self, src_id: str, dst_id: str, relation: str) -> dict[str, Any]:
        if self.store.get_object(src_id) is None or self.store.get_object(dst_id) is None:
            return {"ok": True, "unchanged": True, "skipped": True}
        return self.add_edge(src_id, dst_id, relation)

    def init_from_legacy(self, code: str) -> dict[str, Any]:
        created_nodes = 0
        updated_nodes = 0
        unchanged_nodes = 0
        edges_changed = 0
        state = _read_json(self.work / ".tbench-state.json", {}) or {}
        boot = self._boot(code)
        flags = int((state.get("flags") or {}).get(code) or 0) if isinstance(state.get("flags"), dict) else 0
        submitted = (state.get("submitted_idx") or {}).get(code) if isinstance(state.get("submitted_idx"), dict) else []
        submitted_idx = sorted({int(x) for x in (submitted or []) if isinstance(x, (int, float)) and not isinstance(x, bool)})
        catalog = (state.get("catalog") or {}).get(code) if isinstance(state.get("catalog"), dict) else {}
        raw_total = (catalog or {}).get("flag_total")
        flag_total: int | None = None
        if isinstance(raw_total, (int, float)) and not isinstance(raw_total, bool) and int(raw_total) > 0:
            flag_total = int(raw_total)
        flag_total_state = "known" if flag_total is not None else "unknown"

        def up(node_id: str, node_type: str, state_val: str, **kw: Any) -> str:
            nonlocal created_nodes, updated_nodes, unchanged_nodes
            res = self.upsert_node(code, node_type, node_id=node_id, coverage_state=state_val, **kw)
            if res.get("ok"):
                if res.get("unchanged"):
                    unchanged_nodes += 1
                elif res.get("action") == "create":
                    created_nodes += 1
                else:
                    updated_nodes += 1
            return node_id

        def edge(a: str, b: str, rel: str) -> None:
            nonlocal edges_changed
            res = self.upsert_edge_if_nodes(a, b, rel)
            if res.get("ok") and not res.get("unchanged"):
                edges_changed += 1

        # Challenge root; unknown flag_total stays unknown (never assume one flag).
        challenge_id = _stable_id("challenge", code)
        facts = _read_jsonl(self.work / "teams" / code / "facts.jsonl")
        work_items = self._read_legacy_work_items(code)
        cov_legacy = _read_json(self.work / "teams" / code / "coverage.json", {}) or {}
        tried_lines = []
        try:
            tried_lines = [ln.strip() for ln in (self.work / "teams" / code / "tried.md").read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        except Exception:
            pass
        challenge_state = "checked" if (facts or work_items or cov_legacy.get("methods") or flags or submitted_idx) else "unknown"
        up(
            challenge_id, "challenge", challenge_state,
            boot_id=boot, payload_extra={
                "flag_total": flag_total,
                "flag_total_state": flag_total_state,
                "legacy_flags": flags,
            },
            source={"actor": "system", "kind": "legacy_init"},
        )

        # Flag slots (platform indices are 0-based).
        slots: dict[int, str] = {}
        if flag_total is not None:
            for idx in range(flag_total):
                st = "verified" if idx in submitted_idx else "unknown"
                nid = up(_stable_id("flag", code, idx), "flag_slot", st, boot_id=boot, flag_index=idx)
                slots[idx] = nid
                edge(challenge_id, nid, "HAS_FLAG")
        else:
            for idx in submitted_idx:
                nid = up(_stable_id("flag", code, idx), "flag_slot", "verified", boot_id=boot, flag_index=idx)
                slots[idx] = nid
                edge(challenge_id, nid, "HAS_FLAG")

        # Work items -> Goal nodes.
        goal_nodes: list[str] = []
        seen_wi: set[str] = set()
        for wi in work_items:
            wid = str(wi.get("id") or wi.get("work_item_id") or "")
            if not wid or wid in seen_wi:
                continue
            seen_wi.add(wid)
            status = str(wi.get("status") or "queued")
            st = {"done": "supported", "queued": "planned", "running": "checked",
                  "error": "checked", "cancelled": "checked", "stale": "checked",
                  "blocked": "negative_scoped"}.get(status, "planned")
            methods = []
            if wi.get("method_class"):
                methods = [str(wi["method_class"])]
            actions = []
            if wi.get("objective"):
                actions = [str(wi["objective"])[:240]]
            gid = _stable_id("goal", code, wid)
            up(gid, "goal", st, boot_id=boot, goal_id=str(wi.get("goal_id") or wid),
               related_methods=methods, next_actions=actions,
               payload_extra={"work_item_id": wid, "legacy_status": status})
            goal_nodes.append(gid)
            edge(challenge_id, gid, "HAS_GOAL")

        # Facts -> typed nodes + Evidence coverage nodes.
        evidence_nodes: dict[str, str] = {}
        fact_nodes: list[str] = []
        for i, row in enumerate(facts):
            kind = str(row.get("kind") or "primitive")
            nt = _fact_node_type(kind)
            st = _fact_state(row)
            fid = str(row.get("id") or f"fact-{i}")
            node_id = _stable_id("fact", code, fid)
            methods = [str(row["method"])] if row.get("method") else []
            label = str(row.get("text") or row.get("evidence") or "")[:180]
            extra = {
                "fact_id": fid, "fact_kind": kind, "fact_status": str(row.get("status") or "observed"),
                "claim_type": str(row.get("claim_type") or ""), "label": _telemetry._redact_string(label, 180),
            }
            if row.get("claim_type") == "negative_observation" or kind == "dead_end":
                extra["scope"] = _telemetry.sanitize(row.get("scope") or {})
            up(node_id, nt, st, boot_id=str(row.get("boot_id") or boot), goal_id=str(row.get("goal_id") or ""),
               related_methods=methods, payload_extra=extra, source={"actor": "system", "kind": "legacy_fact"})
            fact_nodes.append(node_id)
            eref = str(row.get("evidence_ref") or row.get("replay") or "").strip()
            if eref:
                ev_id = evidence_nodes.get(eref) or _stable_id("evidence", code, eref)
                evidence_nodes[eref] = ev_id
                up(ev_id, "evidence", "supported" if st in ("verified", "supported") else "checked",
                   boot_id=boot, payload_extra={"evidence_ref": _telemetry._redact_string(eref, 240)},
                   source={"actor": "system", "kind": "legacy_fact"})
                edge(node_id, ev_id, "SUPPORTED_BY")
            # Attach fact/exploit nodes under the first goal when available.
            if goal_nodes and nt in ("entry", "service_relation", "exploit_path", "identity"):
                edge(goal_nodes[0], node_id, "DEPENDS_ON")

        # Legacy coverage.json methods -> exploit_path nodes.
        methods_dict = (cov_legacy or {}).get("methods") if isinstance(cov_legacy, dict) else {}
        if isinstance(methods_dict, dict):
            for method, ent in methods_dict.items():
                if not isinstance(ent, dict):
                    continue
                old_st = str(ent.get("status") or "unknown")
                st = {"positive": "supported", "blocked": "negative_scoped", "covered": "checked"}.get(old_st, "unknown")
                mid = _stable_id("method", code, method)
                up(mid, "exploit_path", st, boot_id=boot, related_methods=[str(method)],
                   payload_extra={"legacy_status": old_st, "legacy_fails": ent.get("fails", 0),
                                  "legacy_finds": ent.get("finds", 0)},
                   source={"actor": "system", "kind": "legacy_coverage"})
                if goal_nodes:
                    edge(goal_nodes[0], mid, "SUPPORTS_PATH")
                else:
                    edge(challenge_id, mid, "HAS_GOAL")

        # tried.md lines -> unknown nodes (bounded; no forced classification).
        for i, line in enumerate(tried_lines[:50]):
            nid = _stable_id("tried", code, line)
            up(nid, "unknown", "checked", boot_id=boot,
               payload_extra={"note": _telemetry._redact_string(line, 240), "source": "tried.md"},
               source={"actor": "system", "kind": "legacy_tried"})

        # Compute and persist completeness on the challenge node.
        summ = self.summary(code)
        up(challenge_id, "challenge", challenge_state, boot_id=boot,
           payload_extra={
               "flag_total": flag_total,
               "flag_total_state": flag_total_state,
               "known_flag_slots": sorted(slots.keys()) if flag_total is None else sorted(range(flag_total)),
               "coverage_completeness": summ.get("coverage_completeness"),
               "legacy_flags": flags,
           },
           source={"actor": "system", "kind": "legacy_init"})
        return {
            "ok": True, "challenge_id": code,
            "created_nodes": created_nodes, "updated_nodes": updated_nodes,
            "unchanged_nodes": unchanged_nodes, "edges_changed": edges_changed,
            "summary": self.summary(code),
        }

    def rebuild(self) -> dict[str, Any]:
        return self.store.rebuild()

    def verify(self) -> dict[str, Any]:
        return self.store.verify()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Minimal Coverage DAG + legacy view")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("init", "summary", "uncovered", "legacy-view", "nodes", "rollup", "stale"):
        p = sub.add_parser(name)
        p.add_argument("--challenge", required=True)
        p.add_argument("--work", default=None)
        p.add_argument("--db", default=None)
        if name == "legacy-view":
            p.add_argument("--write", action="store_true")
            p.add_argument("--out", default=None)
        if name == "stale":
            p.add_argument("--boot", required=True)
            p.add_argument("--no-propagate", action="store_true")
    for name in ("rebuild", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--work", default=None)
        p.add_argument("--db", default=None)
    args = ap.parse_args(argv)
    dag = CoverageDAG(work_dir=getattr(args, "work", None), db_path=getattr(args, "db", None))
    if args.cmd == "init":
        out = dag.init_from_legacy(args.challenge)
    elif args.cmd == "summary":
        out = dag.summary(args.challenge)
    elif args.cmd == "uncovered":
        out = dag.uncovered(args.challenge)
    elif args.cmd == "legacy-view":
        out = dag.legacy_view(args.challenge)
        if args.write:
            if not args.out:
                print(json.dumps({"ok": False, "error": "--write requires --out"}, ensure_ascii=False))
                return 2
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = out_path.with_name(f".{out_path.name}.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(out, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, out_path)
            print(json.dumps({"ok": True, "written": args.out, "methods": len(out.get("methods", {}))}, ensure_ascii=False))
            return 0
    elif args.cmd == "nodes":
        out = {"ok": True, "challenge_id": args.challenge, "nodes": dag.list_nodes(args.challenge)}
    elif args.cmd == "rollup":
        out = dag.rollup_states(args.challenge)
    elif args.cmd == "stale":
        out = dag.mark_boot_stale(args.challenge, args.boot, propagate=not args.no_propagate)
    elif args.cmd == "rebuild":
        out = dag.rebuild()
    elif args.cmd == "verify":
        out = dag.verify()
    else:
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0 if out.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
