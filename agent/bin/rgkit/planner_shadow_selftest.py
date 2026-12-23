#!/usr/bin/env python3
"""Offline checks for shadow hypothesis feedback + scoped NegativeResult."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PLANNER = ROOT / "bin" / "planner_shadow.py"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


def main() -> int:
    sys.path.insert(0, str(ROOT / "bin"))
    import planner_shadow as ps
    import state_store as state
    import coverage_dag as dagmod
    import negative_memory as negmod
    import telemetry as tel

    td = Path(tempfile.mkdtemp(prefix="planner_shadow_test_"))
    os.environ["TBENCH_RUN_STARTED"] = "1798016000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_MAX_SECONDS"] = "3600"
    work = td / "work"
    for code, boot in (("n-01", "boot-n"), ("n-02", "boot-n2"), ("p-01", "boot-p")):
        d = work / "teams" / code
        d.mkdir(parents=True)
        (d / "BOOT.json").write_text(json.dumps({"boot_id": boot}), encoding="utf-8")
    os.environ["TBENCH_WORK_DIR"] = str(work)

    # Surprise classifier.
    cases = [
        ("service returns 200 success", "connection refused", "unexpected_failure"),
        ("403 forbidden", "200 success found admin", "unexpected_success"),
        ("200 found flag", "200 found flag", "expected"),
        ("login success", "contradiction: evidence shows deny", "contradiction"),
        ("anything", "", "insufficient_observation"),
        ("service responds", "connection refused", "unexpected_failure"),
    ]
    for exp, act, want in cases:
        got = ps.classify_surprise(exp, act)
        check(f"surprise {want}", got.get("category") == want and got.get("level") in ps.SURPRISE_LEVELS, f"exp={exp!r} act={act!r} got={got}")

    nm = negmod.NegativeMemory(work_dir=work)
    # Single soft DEAD_END -> downgrade_light, not blocked/global.
    r = nm.record_dead_end("n-01", "credential_brute", target="http://x", identity="anon", path="/admin",
                           condition={"header": "x"}, boot_id="boot-n", evidence_refs=["http 403"])
    check("dead_end record ok", r.get("ok") is True and r["action"] == "create", str(r))
    neg = r["negative"]
    for k in ("negative_id", "challenge_id", "method", "target", "identity", "path", "condition", "boot_id",
              "result", "confidence", "evidence_refs", "attempt_count", "created_at", "expires_at",
              "decay_policy", "retry_policy"):
        check(f"NegativeResult field {k}", k in neg, str(neg))
    ev = nm.evaluate("n-01", "credential_brute", target="http://x", identity="anon", path="/admin",
                     condition={"header": "x"}, boot_id="boot-n")
    check("single dead_end -> downgrade_light", ev.get("decision") == "downgrade_light" and ev.get("effect") == "soft_penalty" and abs(float(ev.get("penalty", 0)) - 0.25) < 1e-6, str(ev))
    # Same scope second failure merges -> downgrade_strong.
    r2 = nm.record_dead_end("n-01", "credential_brute", target="http://x", identity="anon", path="/admin",
                            condition={"header": "x"}, boot_id="boot-n", evidence_refs=["http 403 again"])
    check("same-scope merge increments attempts", r2.get("ok") is True and r2.get("action") == "update" and r2["negative"]["negative_id"] == neg["negative_id"] and r2["negative"]["attempt_count"] == 2 and r2.get("revision") == 2, str(r2))
    ev2 = nm.evaluate("n-01", "credential_brute", target="http://x", identity="anon", path="/admin",
                      condition={"header": "x"}, boot_id="boot-n")
    check("two same-scope failures -> downgrade_strong", ev2.get("decision") == "downgrade_strong" and abs(float(ev2.get("penalty", 0)) - 0.75) < 1e-6, str(ev2))
    # Different identity creates separate scoped negative.
    r3 = nm.record_dead_end("n-01", "credential_brute", target="http://x", identity="admin", path="/admin",
                            condition={"header": "x"}, boot_id="boot-n")
    check("different identity separate negative", r3.get("ok") is True and r3.get("action") == "create" and r3["negative"]["negative_id"] != neg["negative_id"])
    ev3 = nm.evaluate("n-01", "credential_brute", target="http://x", identity="admin", path="/admin",
                      condition={"header": "x"}, boot_id="boot-n")
    check("different identity scope light", ev3.get("decision") == "downgrade_light", str(ev3))
    # Verified negative requires evidence refs, then exact scope blocks.
    bad = nm.record("n-01", "weak_secret", confidence="verified", boot_id="boot-n")
    check("verified negative without evidence rejected", bad.get("ok") is False and "evidence" in str(bad), str(bad))
    rv = nm.record("n-01", "weak_secret", confidence="verified", boot_id="boot-n", evidence_refs=["ev-1"], result="verified_negative")
    check("verified negative accepted", rv.get("ok") is True, str(rv))
    evv = nm.evaluate("n-01", "weak_secret", boot_id="boot-n")
    check("verified negative exact scope blocks", evv.get("decision") == "blocked_scoped" and evv.get("effect") == "verified_negative_scoped_block" and float(evv.get("penalty", 0)) == 5.0, str(evv))
    check("verified negative retry on new positive evidence", nm.evaluate("n-01", "weak_secret", boot_id="boot-n", new_positive_evidence=True).get("decision") == "allow_retry")
    check("verified negative retry on changed boot", nm.evaluate("n-01", "weak_secret", boot_id="boot-new").get("decision") == "allow_retry")
    check("verified negative retry on override reason", nm.evaluate("n-01", "weak_secret", boot_id="boot-n", override_reason="fresh lead").get("decision") == "allow_retry")
    check("verified negative different method allowed", nm.evaluate("n-01", "input_injection", boot_id="boot-n").get("decision") == "allow")
    check("verified negative different challenge allowed", nm.evaluate("n-02", "weak_secret", boot_id="boot-n").get("decision") == "allow")
    # Expired negative ignored.
    rexp = nm.record("n-02", "network_enum", confidence="low", boot_id="boot-n2", expires_at="2000-01-01T00:00:00Z")
    check("expired negative created", rexp.get("ok") is True)
    check("expired negative active list excludes", nm.list("n-02", "network_enum", active_only=True) == [])
    check("expired negative evaluate allows", nm.evaluate("n-02", "network_enum", boot_id="boot-n2").get("decision") == "allow")

    # Rebuild / verify includes negative_results; tamper detected.
    st = state.StateStore(work_dir=work)
    rb = st.rebuild()
    check("rebuild projects negative results", rb.get("ok") is True and rb.get("negative_results", 0) >= 4, str(rb)[:500])
    check("verify negative projection clean", st.verify().get("ok") is True, str(st.verify())[:500])
    check("status counts negative results", st.status().get("negative_results", 0) >= 4)
    conn = sqlite3.connect(str(work / "orchestrator.db"))
    conn.execute("UPDATE negative_results SET attempt_count=99 WHERE negative_id=?", (rv["negative_id"],))
    conn.commit(); conn.close()
    vb = st.verify()
    check("verify detects negative tamper", vb.get("ok") is False and "negative_projection_mismatch" in str(vb), str(vb)[:500])
    st.rebuild()
    check("rebuild repairs negative projection", st.verify().get("ok") is True)
    check("state log strict clean", tel._validate_work(work, strict=True).get("ok") is True, str(tel._validate_work(work, strict=True)))

    # Hypothesis feedback shadow.
    store = state.StateStore(work_dir=work)
    hyp1 = {
        "object_id": "hyp-1", "object_type": "hypothesis", "status": "proposed",
        "challenge_id": "p-01", "boot_id": "boot-p",
        "source": {"actor": "planner", "kind": "planner"},
        "payload": {
            "claim": "login endpoint injectable", "prediction": {"expected_outcome": "service returns 200 success", "confidence": "medium"},
            "falsification": "connection refused", "information_gain": 0.8, "cost_estimate": 0.2,
            "risk_estimate": 0.1, "repetition_key": "input_injection",
        },
    }
    check("create hyp-1", store.append_object(hyp1).get("ok") is True)
    sp = ps.ShadowPlanner(work_dir=work)
    fb = sp.record_feedback("hyp-1", "connection refused")
    check("feedback classifies unexpected_failure", fb.get("ok") is True and fb["surprise"]["category"] == "unexpected_failure" and fb.get("shadow_only") is True and fb.get("ranking_changed") is False, str(fb))
    hobj = store.get_object("hyp-1")
    check("feedback stored in hypothesis payload, status unchanged", hobj["status"] == "proposed" and hobj["payload"].get("feedback_shadow") is True and hobj["payload"].get("observation", {}).get("actual_outcome") == "connection refused" and hobj["payload"].get("surprise", {}).get("category") == "unexpected_failure", str(hobj.get("payload")))
    check("feedback revision history kept", store._current_revision("hyp-1") == 2)
    check("feedback missing hypothesis rejected", sp.record_feedback("hyp-nope", "x").get("ok") is False)

    # More hypotheses + coverage + negatives + repeated legacy work items for shadow plan.
    for h in (
        {"object_id": "hyp-2", "payload": {"claim": "brute creds", "prediction": "admin login success", "falsification": "no hit",
                                           "information_gain": 0.6, "cost_estimate": 0.4, "risk_estimate": 0.3,
                                           "repetition_key": "credential_brute", "method_class": "credential_brute"}},
        {"object_id": "hyp-3", "payload": {"claim": "forge weak secret", "prediction": "admin cookie success", "falsification": "403",
                                           "information_gain": 0.95, "cost_estimate": 0.1, "risk_estimate": 0.1,
                                           "repetition_key": "weak_secret", "method_class": "weak_secret"}},
    ):
        full = {
            "object_id": h["object_id"], "object_type": "hypothesis", "status": "proposed",
            "challenge_id": "p-01", "boot_id": "boot-p",
            "source": {"actor": "planner", "kind": "planner"}, "payload": h["payload"],
        }
        check("create " + h["object_id"], store.append_object(full).get("ok") is True)
    # neg weak_secret already exists for n-01, create p-01 verified negative for suppression.
    rp = nm.record("p-01", "weak_secret", confidence="verified", boot_id="boot-p", evidence_refs=["ev-p1"], result="verified_negative")
    check("p-01 verified negative created", rp.get("ok") is True, str(rp))
    nm.record_dead_end("p-01", "credential_brute", boot_id="boot-p")
    nm.record_dead_end("p-01", "credential_brute", boot_id="boot-p")
    # Legacy repeated directions.
    (work / "teams" / "p-01" / "work_items.json").write_text(json.dumps([
        {"id": "wi1", "method_class": "credential_brute", "status": "done"},
        {"id": "wi2", "method_class": "credential_brute", "status": "error"},
        {"id": "wi3", "method_class": "credential_brute", "status": "done"},
    ]), encoding="utf-8")
    # Coverage DAG setup.
    dag = dagmod.CoverageDAG(work_dir=work)
    ch = dag.upsert_node("p-01", "challenge", coverage_state="checked", payload_extra={"flag_total": 2, "flag_total_state": "known"})
    s0 = dag.upsert_node("p-01", "flag_slot", coverage_state="verified", flag_index=0)
    s1 = dag.upsert_node("p-01", "flag_slot", coverage_state="unknown", flag_index=1)
    g = dag.upsert_node("p-01", "goal", coverage_state="planned", payload_extra={"goal_id": "goal-p1"})
    e = dag.upsert_node("p-01", "entry", coverage_state="unknown", payload_extra={"related_methods": ["input_injection"]}, related_methods=["input_injection"])
    for a, b, rel in ((ch["object_id"], s0["object_id"], "HAS_FLAG"), (ch["object_id"], s1["object_id"], "HAS_FLAG"),
                      (s0["object_id"], g["object_id"], "HAS_GOAL"), (g["object_id"], e["object_id"], "REQUIRES_ENTRY")):
        check("setup edge " + rel, dag.add_edge(a, b, rel).get("ok") is True)
    # sentinel old files must not change
    plan_sentinel = work / "teams" / "p-01" / "plan.json"
    plan_sentinel.write_text('{"sentinel":"old"}', encoding="utf-8")
    wis_sentinel = (work / "teams" / "p-01" / "work_items.json").read_text(encoding="utf-8")
    objs_before = len(store.list_objects(challenge_id="p-01"))
    shadow_file = work / "telemetry" / "planner-shadow.json"
    if shadow_file.exists():
        shadow_file.unlink()
    out = sp.shadow_plan("p-01", write=False)
    check("shadow plan ok + shadow_only", out.get("ok") is True and out.get("mode") == "shadow" and out.get("shadow_only") is True and out.get("ranking_changed") is False, str(out)[:800])
    check("shadow plan policy formula/flag", "ExpectedGain" in out.get("policy", {}).get("formula", "") and out["policy"].get("flag_default") == 0 and out["policy"].get("affects_current_planner") is False)
    check("shadow plan coverage partial", out.get("coverage", {}).get("coverage_completeness") == "partial" and out.get("coverage", {}).get("flag_total") == 2, str(out.get("coverage")))
    check("unfinished goals include slot 1", any(n.get("node_type") == "flag_slot" and n.get("flag_index") == 1 for n in out.get("unfinished_goals", [])), str(out.get("unfinished_goals"))[:400])
    check("repeated directions detected", any(r.get("key") == "credential_brute" and r.get("count", 0) >= 3 for r in out.get("repeated_directions", [])), str(out.get("repeated_directions")))
    check("negative results listed", len(out.get("negative_results", [])) >= 2)
    check("shadow write=False creates no file", not shadow_file.exists())
    # eligible ranked actions bind to hypothesis or explicit goal and have scores
    ranked = out.get("ranked_actions", [])
    check("ranked actions nonempty", len(ranked) > 0 and len(ranked) <= 5)
    check("ranked actions bind hypothesis/goal", all(a.get("binding", {}).get("type") in ("hypothesis", "goal") and a.get("binding", {}).get("id") for a in ranked), str(ranked)[:500])
    scores = [float(a.get("score", 0)) for a in ranked]
    check("ranked actions sorted by score desc", scores == sorted(scores, reverse=True))
    check("verified negative suppresses hyp-3/weak_secret", all(not (a.get("hypothesis_id") == "hyp-3") for a in ranked) and any(a.get("hypothesis_id") == "hyp-3" for a in out.get("suppressed_actions", [])), str([(a.get("candidate_id"), a.get("suppressed_by_negative")) for a in out.get("suppressed_actions", [])]))
    # repeated/negative penalizes brute below clean hypothesis
    scores_by_hyp = {a.get("hypothesis_id"): a.get("score") for a in out.get("ranked_actions", []) if a.get("source") == "hypothesis"}
    check("repeated brute penalized below hyp-1", scores_by_hyp.get("hyp-1", 0) > scores_by_hyp.get("hyp-2", 1), str(scores_by_hyp))
    check("shadow plan does not mutate state or legacy files", len(store.list_objects(challenge_id="p-01")) == objs_before and plan_sentinel.read_text(encoding="utf-8") == '{"sentinel":"old"}' and (work / "teams" / "p-01" / "work_items.json").read_text(encoding="utf-8") == wis_sentinel)
    # write=True only writes telemetry/planner-shadow.json
    outw = sp.shadow_plan("p-01", write=True)
    check("shadow write=True creates telemetry file", shadow_file.exists() and json.loads(shadow_file.read_text(encoding="utf-8")).get("shadow_only") is True)
    check("shadow write keeps plan.json untouched", plan_sentinel.read_text(encoding="utf-8") == '{"sentinel":"old"}')
    # bounded output
    outb = sp.shadow_plan("p-01", max_chars=2500)
    compact_b = json.dumps(outb, ensure_ascii=False, separators=(",", ":"))
    check("shadow plan bounded <= max_chars", len(compact_b) <= 2500, f"len={len(compact_b)}")
    check("bounded plan marked truncated", outb.get("truncated") is True)

    # CLI smoke.
    env = dict(os.environ); env["TBENCH_WORK_DIR"] = str(work)
    cmds = [
        ["shadow-plan", "--challenge", "p-01", "--work", str(work)],
        ["negative-list", "--challenge", "p-01", "--work", str(work)],
        ["negative-evaluate", "--challenge", "p-01", "--method", "weak_secret", "--boot-id", "boot-p", "--work", str(work)],
        ["classify-surprise", "--expected", "200 success", "--actual", "403 forbidden"],
        ["rebuild", "--work", str(work)],
        ["verify", "--work", str(work)],
    ]
    for cmd in cmds:
        p = subprocess.run([sys.executable, str(PLANNER)] + cmd, capture_output=True, text=True, env=env, timeout=30)
        check("CLI " + cmd[0], p.returncode == 0, p.stdout[:300] + p.stderr[:300])
    # CLI negative-record + feedback smoke.
    p = subprocess.run([sys.executable, str(PLANNER), "negative-record", "--challenge", "n-01", "--method", "template_cve",
                        "--confidence", "low", "--boot", "boot-n", "--work", str(work)], capture_output=True, text=True, env=env, timeout=20)
    check("CLI negative-record", p.returncode == 0 and json.loads(p.stdout).get("ok") is True, p.stdout + p.stderr)
    p = subprocess.run([sys.executable, str(PLANNER), "feedback", "--hypothesis-id", "hyp-1",
                        "--actual-outcome", "200 success found flag", "--work", str(work)], capture_output=True, text=True, env=env, timeout=20)
    check("CLI feedback", p.returncode == 0 and json.loads(p.stdout).get("ok") is True, p.stdout + p.stderr)

    print(f"{PASS}/{PASS} planner-shadow checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
