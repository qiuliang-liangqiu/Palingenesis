#!/usr/bin/env python3
"""Offline checks for minimal Coverage DAG + legacy view (no network/model)."""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DAG_PATH = ROOT / "bin" / "coverage_dag.py"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


def load_dag():
    spec = importlib.util.spec_from_file_location("coverage_dag_test", str(DAG_PATH))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    mod = load_dag()
    td = Path(tempfile.mkdtemp(prefix="coverage_dag_test_"))
    os.environ["TBENCH_RUN_STARTED"] = "1798015000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_MAX_SECONDS"] = "3600"
    work = td / "work"
    for code, boot in (("a-01", "boot-a"), ("b-02", "boot-b"), ("c-03", "boot-c")):
        d = work / "teams" / code
        d.mkdir(parents=True)
        (d / "BOOT.json").write_text(json.dumps({"boot_id": boot}), encoding="utf-8")

    state = {
        "owned": [], "flags": {"a-01": 2, "b-02": 2}, "submitted_idx": {"a-01": [0, 1], "b-02": [0, 1]},
        "catalog": {
            "a-01": {"flag_total": 6, "difficulty": "hard", "score": 500},
            "b-02": {"difficulty": "hard", "score": 500},
            "c-03": {"difficulty": "easy", "score": 100},
        },
    }
    (work / ".tbench-state.json").write_text(json.dumps(state), encoding="utf-8")

    facts = [
        {"id": "f-host", "kind": "service", "status": "confirmed", "text": "10.0.0.1:80", "evidence_ref": "http://10.0.0.1:80", "method": "source_disclosure"},
        {"id": "f-entry", "kind": "endpoint", "status": "observed", "text": "/login", "evidence_ref": "sha256:resp1", "method": "input_injection"},
        {"id": "f-cred", "kind": "cred", "status": "confirmed", "text": "admin hash in db", "evidence_ref": "sha256:resp2", "method": "source_disclosure"},
        {"id": "f-vuln", "kind": "vuln", "status": "confirmed", "text": "sqli in login", "evidence_ref": "sha256:resp3", "method": "input_injection"},
        {"id": "f-neg", "kind": "dead_end", "status": "observed", "claim_type": "negative_observation", "text": "403 on /admin as anon", "method": "credential_brute", "evidence_ref": "GET /admin 403", "scope": {"identity": "anon", "condition_only": True}},
        {"id": "f-misc", "kind": "primitive", "status": "observed", "text": "raw note", "method": "network_enum"},
    ]
    (work / "teams" / "a-01" / "facts.jsonl").write_text("\n".join(json.dumps(x) for x in facts) + "\n", encoding="utf-8")
    wis = [
        {"id": "wi-1", "status": "done", "method_class": "source_disclosure", "objective": "read source", "goal_id": "goal-a-01"},
        {"id": "wi-2", "status": "queued", "method_class": "input_injection", "objective": "test login", "goal_id": "goal-a-01"},
    ]
    (work / "teams" / "a-01" / "work_items.json").write_text(json.dumps(wis), encoding="utf-8")
    legacy_cov = {
        "updated": 1,
        "methods": {
            "input_injection": {"status": "positive", "tries": 3, "fails": 1, "finds": 2},
            "credential_brute": {"status": "blocked", "tries": 5, "fails": 3, "finds": 0},
            "weak_secret": {"status": "covered", "tries": 2, "fails": 1, "finds": 0},
            "network_enum": {"status": "unknown", "tries": 0, "fails": 0, "finds": 0},
        },
    }
    cov_path = work / "teams" / "a-01" / "coverage.json"
    cov_path.write_text(json.dumps(legacy_cov), encoding="utf-8")
    cov_orig = cov_path.read_text(encoding="utf-8")
    (work / "teams" / "a-01" / "tried.md").write_text("- 10:00 tried X\n- 10:10 tried Y\n", encoding="utf-8")
    (work / "teams" / "a-01" / "facts.md").write_text("old facts file\n", encoding="utf-8")
    facts_orig = (work / "teams" / "a-01" / "facts.md").read_text(encoding="utf-8")

    dag = mod.CoverageDAG(work_dir=work)
    out = dag.init_from_legacy("a-01")
    check("init_from_legacy ok", out.get("ok") is True and out.get("created_nodes", 0) > 0 and out.get("edges_changed", 0) > 0, str(out)[:600])
    summ = dag.summary("a-01")
    check("known flag_total 6 -> 6 slots", summ.get("flag_total") == 6 and summ.get("flag_total_state") == "known" and len(summ.get("flag_slots", [])) == 6, str(summ)[:500])
    check("submitted indices 0,1 verified; completeness partial", summ.get("known_flag_slots") == [0, 1, 2, 3, 4, 5] and summ.get("verified_slots") == 2 and summ.get("coverage_completeness") == "partial", str(summ)[:500])
    types = summ.get("by_type", {})
    for nt in ("challenge", "flag_slot", "goal", "entry", "service_relation", "identity", "exploit_path", "evidence", "unknown"):
        check(f"typed node present: {nt}", types.get(nt, 0) >= 1, str(types))
    states = summ.get("by_state", {})
    check("negative_scoped recorded separately", states.get("negative_scoped", 0) >= 1, str(states))
    check("old facts.md/coverage.json untouched by init", (work / "teams" / "a-01" / "facts.md").read_text(encoding="utf-8") == facts_orig and cov_path.read_text(encoding="utf-8") == cov_orig)

    # Idempotent second init.
    out2 = dag.init_from_legacy("a-01")
    check("init idempotent", out2.get("ok") is True and out2.get("created_nodes") == 0 and out2.get("updated_nodes") == 0 and out2.get("edges_changed") == 0, str(out2)[:500])

    # Unknown flag_total must stay unknown and never assume a single flag.
    out_b = dag.init_from_legacy("b-02")
    sb = dag.summary("b-02")
    check("unknown flag_total preserved", out_b.get("ok") is True and sb.get("flag_total") is None and sb.get("flag_total_state") == "unknown", str(sb)[:400])
    check("known slots only from submitted_idx (0,1)", sb.get("known_flag_slots") == [0, 1] and len(sb.get("flag_slots", [])) == 2 and sb.get("coverage_completeness") == "unknown", str(sb)[:400])
    out_c = dag.init_from_legacy("c-03")
    sc = dag.summary("c-03")
    check("zero data unknown total -> no implicit slot", out_c.get("ok") is True and sc.get("known_flag_slots") == [] and len(sc.get("flag_slots", [])) == 0 and sc.get("coverage_completeness") == "unknown", str(sc)[:400])

    # Graph edges and node lookup overlays.
    nodes = dag.list_nodes("a-01")
    challenge = next(n for n in nodes if n["payload"]["node_type"] == "challenge")
    slot_nodes = [n for n in nodes if n["payload"]["node_type"] == "flag_slot"]
    goal_nodes = [n for n in nodes if n["payload"]["node_type"] == "goal"]
    entry = next(n for n in nodes if n["payload"]["node_type"] == "entry")
    check("challenge HAS_FLAG edges", len([e for e in dag.neighbors(challenge["object_id"], "out") if e["relation"] == "HAS_FLAG"]) == 6)
    check("challenge HAS_GOAL edge", any(e["relation"] == "HAS_GOAL" for e in dag.neighbors(challenge["object_id"], "out")))
    check("edge relation vocabulary valid", all(e["relation"] in mod.COVERAGE_EDGE_RELATIONS for n in nodes for e in (n.get("relations") or [])))
    gn = dag.get_node(goal_nodes[0]["object_id"])
    check("get_node overlays parent/children ids", challenge["object_id"] in gn["payload"]["parent_ids"] and len(gn["payload"]["children_ids"]) >= 1, str(gn.get("payload", {}))[:300])
    ev_nodes = [n for n in nodes if n["payload"]["node_type"] == "evidence"]
    check("evidence nodes linked via SUPPORTED_BY", bool(ev_nodes) and any(e["relation"] == "SUPPORTED_BY" for n in nodes for e in (n.get("relations") or [])))

    # Legacy view: scoped negative must not become global blocked.
    lv = dag.legacy_view("a-01")
    methods = lv.get("methods", {})
    check("legacy view positive method", methods.get("input_injection", {}).get("status") == "positive", str(methods))
    check("legacy view never emits blocked", all(v.get("status") != "blocked" for v in methods.values()), str(methods))
    check("legacy view negative_scoped marked scoped", methods.get("credential_brute", {}).get("status") == "covered" and methods.get("credential_brute", {}).get("negative_scoped") is True, str(methods))
    check("legacy view does not overwrite coverage.json", cov_path.read_text(encoding="utf-8") == cov_orig)
    out_file = td / "legacy_view.json"
    p = subprocess.run([sys.executable, str(DAG_PATH), "legacy-view", "--challenge", "a-01", "--work", str(work), "--write", "--out", str(out_file)],
                       capture_output=True, text=True, timeout=20)
    check("CLI legacy-view --write --out works", p.returncode == 0 and out_file.exists() and "input_injection" in out_file.read_text(encoding="utf-8"), p.stdout + p.stderr)
    check("explicit legacy output does not touch old file", cov_path.read_text(encoding="utf-8") == cov_orig)

    # Uncovered query: high-value unknown flag slots first.
    unc = dag.uncovered("a-01")
    check("uncovered includes unknown flag slots first", unc.get("count", 0) >= 4 and unc["nodes"][0]["node_type"] == "flag_slot" and unc["nodes"][0]["flag_index"] == 2, str(unc)[:500])
    check("negative_scoped not listed as uncovered", all(n["coverage_state"] != "negative_scoped" for n in unc["nodes"]))

    # Fresh tree API tests on x-01.
    code = "x-01"
    (work / "teams" / code).mkdir(parents=True)
    (work / "teams" / code / "BOOT.json").write_text(json.dumps({"boot_id": "boot-x"}), encoding="utf-8")
    ch = dag.upsert_node(code, "challenge", coverage_state="checked", payload_extra={"flag_total": 1, "flag_total_state": "known"})
    sl = dag.upsert_node(code, "flag_slot", coverage_state="unknown", flag_index=0)
    go = dag.upsert_node(code, "goal", coverage_state="planned")
    e1 = dag.upsert_node(code, "entry", coverage_state="verified")
    e2 = dag.upsert_node(code, "entry", coverage_state="verified")
    for x in (ch, sl, go, e1, e2):
        check("node create " + x.get("object_id", "?"), x.get("ok") is True, str(x))
    check("invalid node type rejected", dag.upsert_node(code, "not_a_type").get("ok") is False)
    check("invalid coverage state rejected", dag.upsert_node(code, "goal", coverage_state="bogus").get("ok") is False)
    cid, sid, gid, e1id, e2id = ch["object_id"], sl["object_id"], go["object_id"], e1["object_id"], e2["object_id"]
    for a, b, r in ((cid, sid, "HAS_FLAG"), (sid, gid, "HAS_GOAL"), (gid, e1id, "REQUIRES_ENTRY"), (gid, e2id, "REQUIRES_ENTRY")):
        er = dag.add_edge(a, b, r)
        check(f"edge {r}", er.get("ok") is True and er.get("unchanged") is False, str(er))
    check("duplicate edge unchanged", dag.add_edge(cid, sid, "HAS_FLAG").get("unchanged") is True)
    check("invalid relation rejected", dag.add_edge(cid, sid, "BOGUS").get("ok") is False)
    check("edge to missing node rejected", dag.add_edge(cid, "cov-missing", "HAS_FLAG").get("ok") is False)
    check("neighbors both directions", len(dag.neighbors(gid, "both")) == 3)

    # Rollup: all children verified => goal/slot verified.
    r = dag.rollup_states(code)
    check("rollup verified propagation", r.get("ok") is True and dag.get_node(gid)["payload"]["coverage_state"] == "verified" and dag.get_node(sid)["payload"]["coverage_state"] == "verified", str(r))
    # One child checked => parent checked.
    dag.update_state(e2id, "checked")
    r = dag.rollup_states(code)
    check("rollup checked propagation", dag.get_node(gid)["payload"]["coverage_state"] == "checked" and dag.get_node(sid)["payload"]["coverage_state"] == "checked", str(r))
    # Contradiction dominates.
    dag.update_state(e1id, "contradicted")
    dag.rollup_states(code)
    check("rollup contradicted dominates", dag.get_node(gid)["payload"]["coverage_state"] == "contradicted", str(dag.get_node(gid)["payload"]))
    # All negative_scoped => negative_scoped (not blocked).
    dag.update_state(e1id, "negative_scoped")
    dag.update_state(e2id, "negative_scoped")
    dag.rollup_states(code)
    check("rollup all negative_scoped -> negative_scoped", dag.get_node(gid)["payload"]["coverage_state"] == "negative_scoped" and dag.get_node(sid)["payload"]["coverage_state"] == "negative_scoped", str(dag.get_node(gid)["payload"]))

    # BOOT staleness propagates to old-boot nodes (and leaves current-boot nodes).
    y = "y-01"
    (work / "teams" / y).mkdir(parents=True)
    (work / "teams" / y / "BOOT.json").write_text(json.dumps({"boot_id": "boot-new"}), encoding="utf-8")
    yn = dag.upsert_node(y, "goal", coverage_state="supported", boot_id="boot-old")
    yn2 = dag.upsert_node(y, "goal", coverage_state="supported", boot_id="boot-new")
    sr = dag.mark_boot_stale(y, "boot-new")
    check("old boot node marked stale", sr.get("ok") is True and dag.get_node(yn["object_id"])["payload"]["coverage_state"] == "stale", str(sr))
    check("current boot node untouched", dag.get_node(yn2["object_id"])["payload"]["coverage_state"] == "supported", str(dag.get_node(yn2["object_id"])["payload"]))

    # Rebuild determinism + coverage projection verification.
    before_nodes = dag.list_nodes("a-01")
    before_edges = dag.neighbors(challenge["object_id"], "out")
    rb = dag.rebuild()
    check("rebuild coverage graph ok", rb.get("ok") is True and rb.get("coverage_nodes", 0) > 0 and rb.get("coverage_edges", 0) > 0, str(rb)[:500])
    check("rebuild preserves a-01 nodes", dag.list_nodes("a-01") == before_nodes)
    check("rebuild preserves challenge edges", sorted(dag.neighbors(challenge["object_id"], "out"), key=lambda x: (x["relation"], x["object_id"])) == sorted(before_edges, key=lambda x: (x["relation"], x["object_id"])))
    check("verify coverage projection clean", dag.verify().get("ok") is True, str(dag.verify())[:500])
    db2 = td / "dag_rebuild.db"
    dag2 = mod.CoverageDAG(work_dir=work, db_path=db2)
    rb2 = dag2.rebuild()
    check("second DB rebuild deterministic", rb2.get("ok") is True and dag2.list_nodes("a-01") == before_nodes and dag2.summary("a-01") == dag.summary("a-01"))
    # Tamper coverage_edges in DB -> verify fails coverage projection mismatch, rebuild repairs.
    conn = sqlite3.connect(str(work / "orchestrator.db"))
    conn.execute("DELETE FROM coverage_edges WHERE src_id=?", (challenge["object_id"],))
    conn.commit(); conn.close()
    vbad = dag.verify()
    check("verify detects coverage projection tamper", vbad.get("ok") is False and "coverage_projection_mismatch" in str(vbad), str(vbad)[:500])
    dag.rebuild()
    check("rebuild repairs coverage projection", dag.verify().get("ok") is True)

    # CLI summary/uncovered/nodes/rollup/rebuild/verify smoke.
    env = dict(os.environ); env["TBENCH_WORK_DIR"] = str(work)
    for cmd in (["summary", "--challenge", "a-01", "--work", str(work)],
                ["uncovered", "--challenge", "a-01", "--work", str(work)],
                ["nodes", "--challenge", "a-01", "--work", str(work)],
                ["rollup", "--challenge", "x-01", "--work", str(work)],
                ["rebuild", "--work", str(work)], ["verify", "--work", str(work)]):
        p = subprocess.run([sys.executable, str(DAG_PATH)] + cmd, capture_output=True, text=True, env=env, timeout=20)
        check("CLI coverage " + cmd[0], p.returncode == 0, p.stdout[:300] + p.stderr[:300])

    print(f"{PASS}/{PASS} coverage-dag checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
