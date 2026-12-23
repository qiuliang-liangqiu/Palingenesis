#!/usr/bin/env python3
"""Offline checks for feature-flag integration into the TS tbench extension."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STAGE = ROOT if (ROOT / "extensions" / "tbench" / "index.ts").exists() else (ROOT / "dist" / "agent-image" / "stage")
HARNESS = ROOT / "bin" / "rgkit" / "integration_harness.mjs"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


def setup_work(work: Path) -> None:
    for code, boot in (("i-01", "boot-i1"), ("i-02", "boot-i2")):
        d = work / "teams" / code
        d.mkdir(parents=True, exist_ok=True)
        (d / "BOOT.json").write_text(json.dumps({"boot_id": boot}), encoding="utf-8")
    now = time.time()
    state = {
        "owned": ["i-01"],
        "started": {"i-01": now - 30},
        "primitive_at": {"i-01": now - 10},
        "flags": {},
        "addrs": {"i-01": ["10.0.0.1:9999"]},
        "catalog": {
            "i-01": {"flag_total": 2, "difficulty": "hard", "score": 500, "is_completed": False},
            "i-02": {"flag_total": 2, "difficulty": "hard", "score": 500, "is_completed": False},
        },
        "completed": {},
    }
    (work / ".tbench-state.json").write_text(json.dumps(state), encoding="utf-8")


def tables(db: Path) -> set[str]:
    if not db.exists():
        return set()
    conn = sqlite3.connect(str(db))
    try:
        return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        conn.close()


def db_contains(db: Path, needle: str) -> bool:
    if not db.exists():
        return False
    conn = sqlite3.connect(str(db))
    try:
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"):
            try:
                for row in conn.execute(f"SELECT * FROM \"{name}\""):
                    if needle in str(row):
                        return True
            except Exception:
                continue
        return False
    finally:
        conn.close()


def main() -> int:
    sys.path.insert(0, str(ROOT / "bin"))
    sys.path.insert(0, str(ROOT / "bin" / "rgkit"))
    import importlib.util
    spec = importlib.util.spec_from_file_location("telemetry_int", str(ROOT / "bin" / "telemetry.py"))
    tel = importlib.util.module_from_spec(spec); spec.loader.exec_module(tel)
    spec2 = importlib.util.spec_from_file_location("verifier_int", str(ROOT / "bin" / "verifier_commit.py"))
    vc = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(vc)

    td = Path(tempfile.mkdtemp(prefix="integration_test_"))
    module_root = Path(os.environ.get("PI_NODE_MODULE_ROOT") or (ROOT / "install" / "releases" / "1.10.0"))
    if not ((module_root / "node_modules" / "typebox").exists() and HARNESS.exists()):
        print("SKIP integration runtime harness (node_modules or harness missing)")
        return 0
    ext_src = STAGE / "extensions" / "tbench" / "index.ts"
    orch_bin = STAGE / "bin" / "orchestrator.py"
    base_env = dict(os.environ)
    base_env.update({
        "TBENCH_TEST_EXT": str(ext_src),
        "TBENCH_NODE_MODULE_ROOT": str(module_root),
        "TBENCH_ORCH_PY": sys.executable,
        "TBENCH_ORCH_BIN": str(orch_bin),
        "TBENCH_RUN_STARTED": "1798019000",
        "TBENCH_MAX_SECONDS": "3600",
        "TBENCH_AUTO_TEAM": "off",
        "TBENCH_TRIAGE": "0",
        "TBENCH_EVENT_TRACE": "0",
        "TBENCH_CHECKPOINT_EVERY": "10",
        "AUTO_TEAM_POLICY": "legacy",
        "FORCE_COLOR": "0",
    })
    for k in ("TBENCH_STATE_V1", "TBENCH_COVERAGE_DAG", "TBENCH_PLANNER_FEEDBACK",
              "TBENCH_VERIFIER_V1", "TBENCH_COMMIT_V1", "TBENCH_ADAPTIVE_SCHEDULER"):
        base_env[k] = "0"

    # 1) Run A: all new flags 0 + trace 0; no events/no new backends.
    w1 = td / "work_run_a"; setup_work(w1)
    env1 = dict(base_env); env1["TBENCH_WORK_DIR"] = str(w1); env1["TBENCH_INTEGRATION_MODE"] = "trace_zero"
    env1["BENCHMARK_BASE_URL"] = "https://mock.invalid"; env1["BENCHMARK_TOKEN"] = "mock-token-for-test"
    p1 = subprocess.run(["node", "--experimental-strip-types", "--no-warnings", str(HARNESS)],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env1, timeout=90, cwd=str(ROOT))
    try:
        o1 = json.loads((p1.stdout or "").strip().splitlines()[-1])
    except Exception:
        o1 = {}
    check("runA harness runs touch/plan/start/submit/poll/dispatch", o1.get("loaded") is True and o1.get("touch_ok") is True and o1.get("plan_ok") is True and o1.get("start_ok") is True and o1.get("submit_ok") is True and o1.get("dispatch_ok") is True and o1.get("poll_ok") is True, (p1.stdout or "")[-800:] + " " + (p1.stderr or "")[-800:])
    check("runA plan output preserves old shape", o1.get("plan_has_old_keys") is True)
    t1 = tables(w1 / "orchestrator.db")
    check("runA creates no new state/scheduler tables", not ({"state_objects", "coverage_nodes", "scheduler_decisions"} & t1), str(t1))
    check("runA creates no planner-shadow", not (w1 / "telemetry" / "planner-shadow.json").exists())
    check("runA creates no commit ledger", not (w1 / "submissions.jsonl").exists())
    check("runA creates no events.jsonl", not (w1 / "telemetry" / "events.jsonl").exists())
    check("runA creates no event checkpoint/head", not (w1 / "telemetry" / "run-checkpoint.json").exists() and not (w1 / "telemetry" / "run-head.json").exists())
    run_a_manifest = json.loads((w1 / "telemetry" / "run.json").read_text(encoding="utf-8"))
    check("runA run.json manifest kept with all flags 0", run_a_manifest.get("effective_config", {}).get("TBENCH_EVENT_TRACE") == "0" and run_a_manifest.get("effective_config", {}).get("TBENCH_STATE_V1") == "0" and run_a_manifest.get("effective_config", {}).get("AUTO_TEAM_POLICY") == "legacy")

    # 2) Run B: trace=1, all other flags 0 -> only telemetry events.
    wb = td / "work_run_b"; setup_work(wb)
    envb = dict(base_env); envb["TBENCH_WORK_DIR"] = str(wb); envb["TBENCH_INTEGRATION_MODE"] = "legacy"
    envb["TBENCH_EVENT_TRACE"] = "1"
    pb = subprocess.run(["node", "--experimental-strip-types", "--no-warnings", str(HARNESS)],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", env=envb, timeout=90, cwd=str(ROOT))
    try:
        ob = json.loads((pb.stdout or "").strip().splitlines()[-1])
    except Exception:
        ob = {}
    check("runB harness runs touch/plan", ob.get("touch_ok") is True and ob.get("plan_ok") is True, (pb.stdout or "")[-500:] + " " + (pb.stderr or "")[-500:])
    check("runB events.jsonl exists", (wb / "telemetry" / "events.jsonl").exists())
    check("runB checkpoint exists", (wb / "telemetry" / "run-checkpoint.json").exists())
    vb = tel._validate_work(wb, strict=True)
    check("runB trace validates chain/checkpoint", vb.get("ok") is True and vb.get("total", 0) >= 2 and vb.get("checkpoint_ok") is True, str(vb)[:600])
    evb = (wb / "telemetry" / "events.jsonl").read_text(encoding="utf-8")
    check("runB only telemetry events (no new backend)", "state_object_appended" not in evb and "scheduler_decision_recorded" not in evb and "commit_ledger_logged" not in evb and "verification_completed" not in evb)
    check("runB no planner-shadow/ledger/new tables", not (wb / "telemetry" / "planner-shadow.json").exists() and not (wb / "submissions.jsonl").exists() and not ({"state_objects", "coverage_nodes", "scheduler_decisions"} & tables(wb / "orchestrator.db")))
    check("runB no flag_sha16 in telemetry events", "flag_sha16" not in evb)
    run_b_manifest = json.loads((wb / "telemetry" / "run.json").read_text(encoding="utf-8"))
    check("runB manifest records trace=1 others=0", run_b_manifest.get("effective_config", {}).get("TBENCH_EVENT_TRACE") == "1" and run_b_manifest.get("effective_config", {}).get("TBENCH_STATE_V1") == "0" and run_b_manifest.get("effective_config", {}).get("TBENCH_COMMIT_V1") == "0")

    # 3) Enabled flags: State/Coverage/Planner/Verifier/Commit/Scheduler shadow.
    w2 = td / "work_enabled"; setup_work(w2)
    env2 = dict(base_env)
    env2.update({
        "TBENCH_WORK_DIR": str(w2), "TBENCH_INTEGRATION_MODE": "enabled",
        "TBENCH_EVENT_TRACE": "1",
        "TBENCH_STATE_V1": "1", "TBENCH_COVERAGE_DAG": "1", "TBENCH_PLANNER_FEEDBACK": "1",
        "TBENCH_VERIFIER_V1": "1", "TBENCH_COMMIT_V1": "1", "TBENCH_ADAPTIVE_SCHEDULER": "1",
        "AUTO_TEAM_POLICY": "shadow",
        "BENCHMARK_BASE_URL": "https://mock.invalid",
        "BENCHMARK_TOKEN": "mock-token-for-test",
    })
    p2 = subprocess.run(["node", "--experimental-strip-types", "--no-warnings", str(HARNESS)],
                        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env2, timeout=120, cwd=str(ROOT))
    try:
        o2 = json.loads((p2.stdout or "").strip().splitlines()[-1])
    except Exception:
        o2 = {}
    check("enabled harness runs touch/plan", o2.get("loaded") is True and o2.get("touch_ok") is True and o2.get("plan_ok") is True, (p2.stdout or "")[-800:] + " " + (p2.stderr or "")[-800:])
    check("enabled plan output preserves old shape", o2.get("plan_has_old_keys") is True)
    check("enabled submit accepted via commit gate", o2.get("submit_ok") is True and o2.get("submit_fetch_after_ok") == 1, str(o2)[:600])
    check("enabled submit without evidence refused before API", o2.get("submit_reject_ok") is True and o2.get("submit_fetch_after_reject") == 1, str(o2)[:600])
    check("enabled start_challenge scheduler hook ok", o2.get("start_ok") is True and o2.get("start_fetch_calls") == 1, str(o2)[:600])
    # State/Coverage/Planner/scheduler artifacts.
    t2 = tables(w2 / "orchestrator.db")
    for needle in ("state_objects", "coverage_nodes", "scheduler_decisions"):
        check("enabled creates table " + needle, needle in t2, str(t2))
    conn = sqlite3.connect(str(w2 / "orchestrator.db"))
    state_count = conn.execute("SELECT COUNT(*) FROM state_objects").fetchone()[0]
    cov_count = conn.execute("SELECT COUNT(*) FROM coverage_nodes").fetchone()[0]
    sched_count = conn.execute("SELECT COUNT(*) FROM scheduler_decisions").fetchone()[0]
    conn.close()
    check("state objects appended", state_count >= 1, str(state_count))
    check("coverage DAG initialized", cov_count >= 1, str(cov_count))
    check("scheduler decision recorded", sched_count >= 1, str(sched_count))
    shadow_file = w2 / "telemetry" / "planner-shadow.json"
    check("planner shadow file written", shadow_file.exists() and json.loads(shadow_file.read_text(encoding="utf-8")).get("shadow_only") is True)
    check("old plan.json still exists", (w2 / "teams" / "i-01" / "plan.json").exists())
    ev2_path = w2 / "telemetry" / "events.jsonl"
    check("events log strict clean", tel._validate_work(w2, strict=True).get("ok") is True, str(tel._validate_work(w2, strict=True)))
    ev2 = ev2_path.read_text(encoding="utf-8")
    for et in ("state_object_appended", "scheduler_decision_recorded", "commit_ledger_logged", "flag_submitted"):
        check("event present " + et, et in ev2)
    check("enabled telemetry has no flag_sha16", "flag_sha16" not in ev2)
    # ledger correctness + no raw flag anywhere.
    ledger = w2 / "submissions.jsonl"
    check("commit ledger exists", ledger.exists())
    rows = [json.loads(l) for l in ledger.read_text(encoding="utf-8").splitlines() if l.strip()] if ledger.exists() else []
    flag1 = "flag{<TEST_INTEGRATION_SECRET_123>}"
    flag2 = "flag{<TEST_INTEGRATION_SECRET_456>}"
    h1 = hashlib.sha256(flag1.encode()).hexdigest()[:16]
    check("ledger has one correct sha16 row", len(rows) == 1 and rows[0].get("verdict") == "correct" and rows[0].get("flag_sha16") == h1, str(rows))
    # Raw flags absent from logs/DB/shadow/ledger.
    leaked = False
    for p in [ev2_path, ledger, shadow_file]:
        try:
            txt = p.read_text(encoding="utf-8")
            if flag1 in txt or "TEST_INTEGRATION_SECRET_456" in txt:
                leaked = True
        except Exception:
            pass
    if db_contains(w2 / "orchestrator.db", flag1) or db_contains(w2 / "orchestrator.db", "TEST_INTEGRATION_SECRET_456"):
        leaked = True
    check("raw integration flags never stored/logged", not leaked)
    # Ledger compatible with verifier_commit counters.
    gw = vc.CommitGateway(work_dir=w2, ledger_path=ledger)
    check("ledger counters correct=1", gw.ledger_counters("i-01").get("correct") == 1 and gw.ledger_counters("i-01").get("flags") == {h1})
    # start_challenge state updated
    st = json.loads((w2 / ".tbench-state.json").read_text(encoding="utf-8"))
    check("started i-02 tracked", "i-02" in st.get("owned", []))
    # Static feature-flag defaults and hooks in stage + clean2.
    ts = ext_src.read_text(encoding="utf-8")
    clean_path = ROOT / "dist" / "agent-image" / "clean2" / "tbench_tools.ts"
    if not clean_path.exists():
        clean_path = ROOT.parent / "clean2" / "tbench_tools.ts"
    clean_available = clean_path.exists()
    clean = clean_path.read_text(encoding="utf-8") if clean_available else ts
    for needle in ["FLAG_STATE_V1", "FLAG_COVERAGE_DAG", "FLAG_PLANNER_FEEDBACK", "FLAG_VERIFIER_V1", "FLAG_COMMIT_V1", "FLAG_ADAPTIVE_SCHEDULER", "AUTO_TEAM_POLICY", "bridgeScript(", "COMMIT POLICY REFUSED", "planner_shadow.py", "coverage_dag.py", "scheduler_shadow.py", "verifier_commit.py", "state_store.py", "TELEMETRY_PAYLOAD_ALLOWLIST", "telemetryEventHash", "TELEMETRY_CHECKPOINT"]:
        check("stage extension has " + needle, needle in ts)
        if clean_available:
            check("clean2 parity has " + needle, needle in clean)
    check("feature flags default off", 'process.env.TBENCH_STATE_V1 === "1"' in ts and 'process.env.TBENCH_COMMIT_V1 === "1"' in ts and 'process.env.AUTO_TEAM_POLICY || "legacy"' in ts and 'TBENCH_EVENT_TRACE ?? "0"' in ts)

    print(f"{PASS}/{PASS} integration checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
