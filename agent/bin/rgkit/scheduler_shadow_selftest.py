#!/usr/bin/env python3
"""Offline checks for shadow adaptive scheduler + resource ledger."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "bin" / "scheduler_shadow.py"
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
    import scheduler_shadow as schmod
    import state_store as state
    import coverage_dag as dagmod
    import planner_shadow as ps
    import negative_memory as negmod
    import telemetry as tel

    td = Path(tempfile.mkdtemp(prefix="scheduler_shadow_test_"))
    work = td / "work"
    work.mkdir(parents=True)
    os.environ["TBENCH_RUN_STARTED"] = "1798018000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_MAX_SECONDS"] = "3600"
    os.environ["TBENCH_WORK_DIR"] = str(work)
    os.environ.pop("AUTO_TEAM_POLICY", None)
    db = work / "orchestrator.db"

    # 0) Pure continuation rules.
    s = schmod.should_continue_box
    check("continue budget exhausted", s({"flags": 0, "flag_total": 2}, {"remaining": 0})["action"] == "close" and "budget_exhausted" in s({"flags": 0, "flag_total": 2}, {"remaining": 0})["reasons"])
    check("platform deadline closes", s({"platform_deadline_reached": True}, 1000)["action"] == "close")
    check("completed within grace continues", s({"flags": 2, "flag_total": 2, "within_completed_grace": True}, 1000)["action"] == "continue")
    check("completed outside grace closes", s({"flags": 2, "flag_total": 2, "within_completed_grace": False}, 1000)["action"] == "close")
    check("running high-value continues", s({"has_running_high_value_step": True}, 1000)["reasons"] == ["running_high_value_step"])
    check("recent verified progress continues", s({"has_recent_verified_progress": True}, 1000)["action"] == "continue")
    check("uncovered evidence continues", s({"has_uncovered_goal_with_evidence": True}, 1000)["action"] == "continue")
    check("repeated low info closes", s({"has_only_repeated_low_information_attempts": True}, 1000)["action"] == "close")
    rv = s({"tier_soft_deadline_reached": True}, 1000)
    check("tier soft deadline requires review", rv["action"] == "review" and rv["requires_commander_review"] is True)
    check("within stall grace continues", s({"within_stall_grace": True}, 1000)["action"] == "continue")
    check("stall grace exhausted closes", s({"within_stall_grace": False}, 1000)["action"] == "close")

    # Setup challenges.
    for code, boot in (("s-01", "boot-s"), ("simple-01", "boot-simple"), ("rep-01", "boot-rep"), ("ev-01", "boot-ev")):
        d = work / "teams" / code
        d.mkdir(parents=True)
        (d / "BOOT.json").write_text(json.dumps({"boot_id": boot}), encoding="utf-8")
    now = time.time()
    legacy_state = {
        "flags": {"s-01": 1, "simple-01": 0, "rep-01": 0, "ev-01": 0},
        "submitted_idx": {"s-01": [0]},
        "started": {"s-01": now - 100, "simple-01": now - 100, "rep-01": now - 100, "ev-01": now - 100},
        "primitive_at": {"s-01": now - 50},
        "catalog": {
            "s-01": {"flag_total": 3, "difficulty": "hard", "score": 500},
            "simple-01": {"flag_total": 1, "difficulty": "easy", "score": 100},
            "rep-01": {"flag_total": 1, "difficulty": "medium", "score": 100},
            "ev-01": {"flag_total": 1, "difficulty": "medium", "score": 100},
        },
        "completed": {},
    }
    (work / ".tbench-state.json").write_text(json.dumps(legacy_state), encoding="utf-8")
    (work / "teams" / "rep-01" / "work_items.json").write_text(json.dumps([
        {"id": "w1", "method_class": "credential_brute", "status": "done"},
        {"id": "w2", "method_class": "credential_brute", "status": "error"},
        {"id": "w3", "method_class": "credential_brute", "status": "done"},
    ]), encoding="utf-8")

    sched = schmod.AdaptiveScheduler(work_dir=work, db_path=db)
    check("default policy legacy", sched.policy == "legacy" and sched.auto_team == "all")

    # 1) Resource ledger + sanitized events.
    ru = sched.record_usage("s-01", "tokens", 123, unit="tokens", source="test", meta={"note": "flag{<TEST_SCHED_SECRET_999>}"})
    check("record_usage ok", ru.get("ok") is True and ru.get("id") >= 1, str(ru))
    sched.record_usage("s-01", "seconds", 45, unit="s", source="test")
    rs = sched.resource_summary("s-01")
    check("resource summary aggregates", rs.get("entries") == 2 and rs["by_type"]["tokens"]["total"] == 123 and rs["by_type"]["seconds"]["total"] == 45, str(rs))
    ev_text = (work / "telemetry" / "events.jsonl").read_text(encoding="utf-8")
    check("resource event recorded + secret redacted", "resource_usage_recorded" in ev_text and "TEST_SCHED_SECRET_999" not in ev_text)

    # 2) Setup s-01 state/hypotheses/coverage/negatives for shadow dispatch.
    store = state.StateStore(work_dir=work, db_path=db)
    dag = dagmod.CoverageDAG(work_dir=work, db_path=db)
    nm = negmod.NegativeMemory(work_dir=work, db_path=db)
    hypotheses = [
        ("hyp-a", "input_injection", 0.8, 0.2, 0.1),
        ("hyp-b", "weak_secret", 0.7, 0.2, 0.1),
        ("hyp-c", "source_disclosure", 0.9, 0.2, 0.1),
        ("hyp-d", "credential_brute", 0.95, 0.1, 0.1),
    ]
    for hid, method, gain, cost, risk in hypotheses:
        obj = {
            "object_id": hid, "object_type": "hypothesis", "status": "proposed",
            "challenge_id": "s-01", "boot_id": "boot-s",
            "source": {"actor": "planner", "kind": "planner"},
            "payload": {
                "claim": f"{method} test", "prediction": {"expected_outcome": "success", "confidence": "medium"},
                "falsification": "no effect", "information_gain": gain, "cost_estimate": cost,
                "risk_estimate": risk, "repetition_key": method, "method_class": method,
            },
        }
        check("setup hypothesis " + hid, store.append_object(obj).get("ok") is True)
    # suppress hyp-d with verified negative.
    rn = nm.record("s-01", "credential_brute", confidence="verified", boot_id="boot-s", evidence_refs=["ev-neg"])
    check("setup verified negative", rn.get("ok") is True)
    (work / "teams" / "s-01" / "work_items.json").write_text(json.dumps([
        {"id": "wi-1", "method_class": "credential_brute", "status": "done"},
        {"id": "wi-2", "method_class": "credential_brute", "status": "error"},
    ]), encoding="utf-8")
    ch = dag.upsert_node("s-01", "challenge", coverage_state="checked", payload_extra={"flag_total": 3, "flag_total_state": "known"})
    s0 = dag.upsert_node("s-01", "flag_slot", coverage_state="verified", flag_index=0)
    s1 = dag.upsert_node("s-01", "flag_slot", coverage_state="unknown", flag_index=1)
    s2 = dag.upsert_node("s-01", "flag_slot", coverage_state="unknown", flag_index=2)
    g = dag.upsert_node("s-01", "goal", coverage_state="planned")
    for a, b, rel in ((ch["object_id"], s0["object_id"], "HAS_FLAG"), (ch["object_id"], s1["object_id"], "HAS_FLAG"),
                      (ch["object_id"], s2["object_id"], "HAS_FLAG"), (s0["object_id"], g["object_id"], "HAS_GOAL")):
        check("setup edge " + rel, dag.add_edge(a, b, rel).get("ok") is True)
    # sentinels
    plan_sentinel = work / "teams" / "s-01" / "plan.json"
    plan_sentinel.write_text('{"sentinel":"sched"}', encoding="utf-8")
    wis_before = (work / "teams" / "s-01" / "work_items.json").read_text(encoding="utf-8")
    objs_before = len(store.list_objects(challenge_id="s-01"))

    # 3) Shadow dispatch legacy/shadow/diverse policies, no writes.
    out = sched.shadow_dispatch("s-01", policy="legacy", state_ctx={"budget_remaining_s": 1800, "difficulty": "hard", "score": 500, "flag_total": 3, "flags": 1})
    check("shadow dispatch ok + shadow_only", out.get("ok") is True and out.get("mode") == "shadow" and out.get("shadow_only") is True and out.get("applied") is False, str(out)[:700])
    check("legacy plan reflects auto_team all", out.get("legacy_plan", {}).get("suggested_count") == 3 and out["legacy_plan"].get("roles") == ["recon", "exploit", "verifier"], str(out.get("legacy_plan")))
    div = out.get("diverse_plan", {})
    selected = out.get("selected", [])
    check("diverse plan selected 1..3", 1 <= len(selected) <= 3 and div.get("suggested_count") == len(selected), str(div)[:500])
    check("diverse roles subset", all(w.get("role") in ("recon", "exploit", "verifier") for w in selected))
    keys = [w.get("repetition_key") for w in selected]
    check("selected directions distinct", len(keys) == len(set(keys)), str(keys))
    check("verified negative suppresses hyp-d", all(w.get("hypothesis_id") != "hyp-d" for w in selected), str([(w.get("hypothesis_id"), w.get("method_class")) for w in selected]))
    for w in selected:
        missing = [k for k in schmod.REQUIRED_DISPATCH_FIELDS if k not in w]
        check("dispatch fields present " + str(w.get("dispatch_id")), not missing, str(missing))
        check("suggested timeout bounded " + str(w.get("dispatch_id")), 15 <= int(w.get("suggested_timeout_s", 0)) <= 900)
        check("binding present " + str(w.get("dispatch_id")), bool((w.get("binding") or {}).get("type")) and bool((w.get("binding") or {}).get("id")))
    check("shadow dispatch does not mutate legacy/state files", plan_sentinel.read_text(encoding="utf-8") == '{"sentinel":"sched"}' and (work / "teams" / "s-01" / "work_items.json").read_text(encoding="utf-8") == wis_before and len(store.list_objects(challenge_id="s-01")) == objs_before)
    check("no scheduler decision recorded by default", sched.decision_list("s-01") == [])
    # policy env/override; always applied false.
    sched_shadow = schmod.AdaptiveScheduler(work_dir=work, db_path=db, policy="shadow")
    check("policy shadow selected", sched_shadow.policy == "shadow")
    out_s = sched_shadow.shadow_dispatch("s-01", state_ctx={"budget_remaining_s": 1800})
    check("shadow policy still not applied", out_s.get("policy") == "shadow" and out_s.get("applied") is False and out_s.get("mode") == "shadow")
    out_d = sched.shadow_dispatch("s-01", policy="diverse", state_ctx={"budget_remaining_s": 1800})
    check("diverse policy still shadow-only in python module", out_d.get("policy") == "diverse" and out_d.get("applied") is False and out_d.get("mode") == "shadow")
    # budget clamp.
    out_b = sched.shadow_dispatch("s-01", policy="shadow", state_ctx={"budget_remaining_s": 200})
    check("budget clamps suggested timeouts", all(15 <= int(w.get("suggested_timeout_s", 0)) <= 140 for w in out_b.get("selected", [])), str([w.get("suggested_timeout_s") for w in out_b.get("selected", [])]))
    # simple task stays main direct.
    out_simple = sched.shadow_dispatch("simple-01", policy="shadow", state_ctx={"budget_remaining_s": 1800})
    check("simple task recommends main_direct", out_simple.get("diverse_plan", {}).get("recommendation") == "main_direct" and out_simple.get("diverse_plan", {}).get("suggested_count") == 0, str(out_simple.get("diverse_plan"))[:400])
    # record decision only when asked.
    out_rec = sched.shadow_dispatch("s-01", policy="shadow", state_ctx={"budget_remaining_s": 1800}, record=True)
    check("record=True persists decision", out_rec.get("ok") is True and out_rec.get("decision_id") and out_rec.get("event_id"), str(out_rec)[:400])
    dlist = sched.decision_list("s-01")
    check("decision-list contains shadow decision applied=0", len(dlist) == 1 and dlist[0]["applied"] == 0 and dlist[0]["mode"] == "shadow" and dlist[0]["decision_kind"] == "shadow_dispatch", str(dlist))
    events_text = (work / "telemetry" / "events.jsonl").read_text(encoding="utf-8")
    check("scheduler decision event recorded", "scheduler_decision_recorded" in events_text)

    # 4) evaluate_box wrapper + derivation.
    base_ctx = {"budget_remaining_s": 1000, "is_completed": False, "flags": 0, "flag_total": 1, "age_s": 10,
                "tier_soft_deadline_s": 600, "within_stall_grace": True,
                "has_running_high_value_step": False, "has_recent_verified_progress": False,
                "has_uncovered_goal_with_evidence": False, "has_only_repeated_low_information_attempts": False}
    eb = sched.evaluate_box("simple-01", base_ctx)
    check("evaluate_box continue within stall", eb.get("ok") is True and eb.get("action") == "continue" and eb.get("shadow_only") is True and eb.get("applied") is False, str(eb)[:400])
    check("evaluate_box running high value", sched.evaluate_box("simple-01", {**base_ctx, "has_running_high_value_step": True})["reasons"] == ["running_high_value_step"])
    check("evaluate_box tier soft review", sched.evaluate_box("simple-01", {**base_ctx, "tier_soft_deadline_reached": True})["action"] == "review")
    check("evaluate_box budget zero close", sched.evaluate_box("simple-01", {**base_ctx, "budget_remaining_s": 0})["action"] == "close")
    check("evaluate_box completed grace", sched.evaluate_box("simple-01", {**base_ctx, "flags": 1, "flag_total": 1, "within_completed_grace": True})["action"] == "continue")
    check("evaluate_box completed close", sched.evaluate_box("simple-01", {**base_ctx, "flags": 1, "flag_total": 1, "within_completed_grace": False})["action"] == "close")
    # Derive repeated low information from legacy work items.
    er = sched.evaluate_box("rep-01", {"budget_remaining_s": 1000, "flags": 0, "flag_total": 1, "age_s": 10, "tier_soft_deadline_s": 600})
    check("evaluate_box derives repeated low info", er.get("action") == "close" and "repeated_low_information_attempts" in er.get("reasons", []), str(er)[:500])
    # Derive uncovered goal with evidence from coverage DAG.
    ed = dagmod.CoverageDAG(work_dir=work, db_path=db)
    evnode = ed.upsert_node("ev-01", "flag_slot", coverage_state="unknown", flag_index=0, evidence_refs=["ev-ref-1"],
                            payload_extra={"flag_total": 1, "flag_total_state": "known"})
    eev = sched.evaluate_box("ev-01", {"budget_remaining_s": 1000, "flags": 0, "flag_total": 1, "age_s": 10, "tier_soft_deadline_s": 600})
    check("evaluate_box derives uncovered evidence", eev.get("action") == "continue" and "uncovered_goal_with_evidence" in eev.get("reasons", []), str(eev)[:500])
    # record box decision.
    ebr = sched.evaluate_box("simple-01", base_ctx, record=True)
    check("evaluate_box record creates decision", bool(ebr.get("decision_id")) and any(x["decision_kind"] == "box_continuation" for x in sched.decision_list("simple-01")), str(ebr)[:300])

    # 5) CLI smoke.
    env = dict(os.environ); env["TBENCH_WORK_DIR"] = str(work)
    cmds = [
        ["shadow-dispatch", "--challenge", "s-01", "--policy", "shadow", "--work", str(work), "--db", str(db),
         "--state-json", json.dumps({"budget_remaining_s": 1800})],
        ["evaluate-box", "--challenge", "simple-01", "--work", str(work), "--db", str(db),
         "--state-json", json.dumps(base_ctx)],
        ["record-usage", "--challenge", "s-01", "--resource-type", "http_requests", "--amount", "12", "--unit", "req", "--work", str(work), "--db", str(db)],
        ["resources", "--challenge", "s-01", "--work", str(work), "--db", str(db)],
        ["decision-list", "--challenge", "s-01", "--work", str(work), "--db", str(db)],
    ]
    for cmd in cmds:
        p = subprocess.run([sys.executable, str(MODULE)] + cmd, capture_output=True, text=True, env=env, timeout=30)
        check("CLI " + cmd[0], p.returncode == 0, p.stdout[:300] + p.stderr[:300])
    check("CLI shadow-dispatch applied false", json.loads(subprocess.run([sys.executable, str(MODULE)] + cmds[0], capture_output=True, text=True, env=env, timeout=30).stdout).get("applied") is False)
    check("state log strict clean", tel._validate_work(work, strict=True).get("ok") is True, str(tel._validate_work(work, strict=True)))
    # State/coverage projections still verify clean after scheduler events/tables.
    check("state verify clean with scheduler tables", sched.store.verify().get("ok") is True, str(sched.store.verify())[:500])
    # migration 5 present.
    conn = sqlite3.connect(str(db))
    vers = [int(r[0]) for r in conn.execute("SELECT version FROM state_schema_migrations ORDER BY version")]
    conn.close()
    check("scheduler migration 5 recorded", 5 in vers, str(vers))

    print(f"{PASS}/{PASS} scheduler-shadow checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
