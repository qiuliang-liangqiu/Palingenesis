#!/usr/bin/env python3
"""Offline checks for Phase-1 State Envelope + SQLite projection (no network/model)."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE_PATH = ROOT / "bin" / "state_store.py"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


def load_state():
    spec = importlib.util.spec_from_file_location("state_store_test", str(STATE_PATH))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def envelopes():
    return [
        {
            "object_id": "obs-1", "object_type": "observation", "status": "observed",
            "challenge_id": "a-01", "boot_id": "boot-a",
            "source": {"actor": "main", "kind": "tool", "job_id": "job-1"},
            "scope": {"identity": "anon", "path": "/admin", "boot_id": "boot-a"},
            "payload": {"claim": "GET /admin returned 403", "response_hash": "sha256:abc"},
        },
        {
            "object_id": "fact-1", "object_type": "fact", "status": "observed",
            "challenge_id": "a-01", "boot_id": "boot-a",
            "source": {"actor": "main", "kind": "tool"},
            "payload": {"claim": "service is Flask", "claim_type": "fact"},
            "evidence_refs": ["ev-1"],
        },
        {
            "object_id": "hyp-1", "object_type": "hypothesis", "status": "proposed",
            "challenge_id": "a-01", "boot_id": "boot-a",
            "source": {"actor": "planner", "kind": "planner"},
            "payload": {
                "claim": "weak secret key may forge session",
                "prediction": "forged cookie gets admin",
                "falsification": "403 with fresh cookie",
                "information_gain": 0.7, "cost_estimate": 0.2, "risk_estimate": 0.1,
                "repetition_key": "a-01|weak_secret|anon",
            },
        },
        {
            "object_id": "step-1", "object_type": "step", "status": "queued",
            "challenge_id": "a-01", "boot_id": "boot-a",
            "source": {"actor": "planner", "kind": "planner"},
            "relations": [{"relation": "DEPENDS_ON", "target_id": "hyp-1"}],
            "payload": {"goal_id": "goal-1", "hypothesis_id": "hyp-1", "worker_id": "w1", "task": "test key"},
        },
        {
            "object_id": "cov-1", "object_type": "coverage", "status": "unknown",
            "challenge_id": "a-01", "boot_id": "boot-a",
            "source": {"actor": "system", "kind": "coverage"},
            "payload": {"node_type": "flag_slot", "goal_id": "goal-1", "coverage_state": "unknown"},
        },
        {
            "object_id": "ev-1", "object_type": "evidence", "status": "captured",
            "challenge_id": "a-01", "boot_id": "boot-a",
            "source": {"actor": "worker-1", "kind": "tool"},
            "payload": {
                "evidence_type": "http_response", "raw_ref": "raw/response/1",
                "content_hash": "sha256:def", "captured_by": "worker-1",
                "independent": False, "verification": {"verifier_id": None, "method": None, "result": "unverified"},
            },
        },
    ]


def main() -> int:
    mod = load_state()
    td = Path(tempfile.mkdtemp(prefix="state_store_test_"))
    os.environ["TBENCH_RUN_STARTED"] = "1798014000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_MAX_SECONDS"] = "3600"
    work = td / "work_main"
    work.mkdir(parents=True)
    (work / "teams" / "a-01").mkdir(parents=True)
    (work / "teams" / "a-01" / "BOOT.json").write_text(json.dumps({"boot_id": "boot-a"}), encoding="utf-8")
    db = work / "orchestrator.db"
    store = mod.StateStore(work_dir=work, db_path=db)

    # Six object types append and project.
    for raw in envelopes():
        res = store.append_object(raw)
        check(f"append {raw['object_id']}", bool(res.get("ok")) and res.get("revision") == 1, str(res))
    check("six objects projected", store.status().get("objects") == 6, str(store.status()))
    check("six history rows", store.status().get("history") == 6, str(store.status()))
    check("schema migration version 1", any(m.get("version") == 1 for m in store.status().get("migrations", [])))
    ev = store.get_object("ev-1")
    check("get roundtrip", isinstance(ev, dict) and ev.get("object_type") == "evidence" and ev.get("integrity", {}).get("content_hash", "").startswith("sha256:"))
    check("verify clean projection", store.verify().get("ok") is True, str(store.verify()))

    # Envelope validation failures.
    bad = copy.deepcopy(envelopes()[0]); bad["object_id"] = "obs-unknown"
    bad["id"] = "x"
    r = store.append_object(bad, action="create")
    check("unknown field rejected", r.get("ok") is False and "unknown_fields" in str(r), str(r))
    bad = copy.deepcopy(envelopes()[0]); bad["object_id"] = "obs-bad"; bad["payload"] = {}
    r = store.append_object(bad, action="create")
    check("missing payload field rejected", r.get("ok") is False and "missing_payload" in str(r), str(r))
    bad = copy.deepcopy(envelopes()[0]); bad["object_id"] = "obs-hash"; bad["integrity"] = {"content_hash": "sha256:deadbeef"}
    r = store.append_object(bad, action="create")
    check("bad content hash rejected", r.get("ok") is False and "content_hash_mismatch" in str(r), str(r))
    bad = copy.deepcopy(envelopes()[0]); bad["object_id"] = "obs-boot"; bad["scope"]["boot_id"] = "boot-other"
    r = store.append_object(bad, action="create")
    check("boot scope mismatch rejected", r.get("ok") is False and "boot_scope_mismatch" in str(r), str(r))

    # Fact status policy: direct verified create rejected; illegal jump rejected.
    bad_fact = {
        "object_id": "fact-bad", "object_type": "fact", "status": "verified",
        "challenge_id": "a-01", "boot_id": "boot-a",
        "source": {"actor": "worker", "kind": "dance"},
        "payload": {"claim": "x"}, "evidence_refs": ["e"],
    }
    r = store.append_object(bad_fact)
    check("direct verified fact create rejected", r.get("ok") is False and "missing_verified_by" in str(r) or "missing_verification_method" in str(r), str(r))
    r = store.promote_fact("fact-1", "verified", evidence_refs=["ev-2"], verification_method="independent", verified_by="verifier")
    check("illegal fact jump rejected", r.get("ok") is False and "illegal_fact_transition" in str(r), str(r))
    # Legal chain observed -> corroborated -> confirmed -> verified.
    r = store.promote_fact("fact-1", "corroborated", evidence_refs=["ev-2"])
    check("fact observed->corroborated", r.get("ok") is True and r.get("revision") == 2, str(r))
    r = store.promote_fact("fact-1", "confirmed", evidence_refs=["ev-3"], verification_method="independent_reproduction")
    check("fact corroborated->confirmed", r.get("ok") is True and r.get("revision") == 3, str(r))
    r = store.promote_fact("fact-1", "verified", evidence_refs=["ev-4"], verification_method="independent_reproduction", verified_by="verifier-1")
    check("fact confirmed->verified", r.get("ok") is True and r.get("revision") == 4, str(r))
    fact = store.get_object("fact-1")
    check("fact final verified + method/by", fact["status"] == "verified" and fact["payload"].get("verified_by") == "verifier-1" and fact["payload"].get("verification_method") == "independent_reproduction", str(fact))
    r = store.promote_fact("fact-1", "confirmed", verification_method="x", verified_by="verifier-2")
    check("verified->confirmed rejected", r.get("ok") is False and "illegal_fact_transition" in str(r), str(r))
    r = store.promote_fact("obs-1", "confirmed", verification_method="x")
    check("promote non-fact rejected", r.get("ok") is False and "not_fact" in str(r), str(r))
    # Check parent hash chain in history.
    conn = sqlite3.connect(str(db)); conn.row_factory = sqlite3.Row
    rows = [json.loads(r["data_json"]) for r in conn.execute("SELECT data_json FROM state_object_history WHERE object_id='fact-1' ORDER BY revision")]
    conn.close()
    chain_ok = len(rows) == 4 and all(rows[i]["integrity"].get("parent_hash") == rows[i - 1]["integrity"]["content_hash"] for i in range(1, len(rows)))
    check("fact revision history parent_hash chain", chain_ok, str([(r["status"], r.get("integrity", {}).get("parent_hash")) for r in rows]))

    # Optimistic concurrency guard on current revision.
    before_log_lines = len((work / "telemetry" / "events.jsonl").read_text(encoding="utf-8").splitlines())
    cur = store.get_object("step-1")
    cur["payload"]["task"] = "new task"
    r = store.append_object(cur, action="update", expected_revision=99)
    check("revision conflict rejected", r.get("ok") is False and "revision_conflict" in str(r), str(r))
    after_log_lines = len((work / "telemetry" / "events.jsonl").read_text(encoding="utf-8").splitlines())
    check("revision conflict writes no log", before_log_lines == after_log_lines)
    r = store.append_object(cur, action="update", expected_revision=1)
    check("correct expected revision accepted", r.get("ok") is True and r.get("revision") == 2, str(r))

    # Sanitization before hashing, and no plaintext flags in event log.
    sec = {
        "object_id": "obs-secret", "object_type": "observation", "status": "observed",
        "challenge_id": "a-01", "boot_id": "boot-a",
        "source": {"actor": "main", "kind": "tool"},
        "payload": {"claim": "fetched flag{<TEST_STATE_SECRET_123>} with token=abc", "password": "hunter2"},
    }
    r = store.append_object(sec)
    check("secret observation accepted", r.get("ok") is True, str(r))
    log_text = (work / "telemetry" / "events.jsonl").read_text(encoding="utf-8")
    check("state log redacts flag/password", "TEST_STATE_SECRET_123" not in log_text and "hunter2" not in log_text)
    check("state log strict validator clean", mod._telemetry._validate_work(work, strict=True).get("ok") is True, str(mod._telemetry._validate_work(work, strict=True)))
    check("post-secret verify clean", store.verify().get("ok") is True, str(store.verify()))

    # Deterministic rebuild twice, plus delete projection and rebuild from log.
    out1 = store.rebuild()
    check("rebuild main ok", out1.get("ok") is True and out1.get("objects", 0) >= 7, str(out1))
    objs1 = store.list_objects()
    db2 = td / "rebuild2.db"
    out2 = store.rebuild(db_path=db2)
    store2 = mod.StateStore(work_dir=work, db_path=db2)
    objs2 = store2.list_objects()
    check("rebuild deterministic objects", out2.get("ok") is True and objs1 == objs2, f"n1={len(objs1)} n2={len(objs2)}")
    conn1 = sqlite3.connect(str(db)); conn1.row_factory = sqlite3.Row
    conn2 = sqlite3.connect(str(db2)); conn2.row_factory = sqlite3.Row
    hist1 = [dict(r) for r in conn1.execute("SELECT object_id, revision, action, event_id, ts, data_json FROM state_object_history ORDER BY history_id")]
    hist2 = [dict(r) for r in conn2.execute("SELECT object_id, revision, action, event_id, ts, data_json FROM state_object_history ORDER BY history_id")]
    conn1.close(); conn2.close()
    check("rebuild deterministic history", len(hist1) == len(hist2) and all(
        (a["object_id"], a["revision"], a["action"], a["event_id"], a["data_json"]) == (b["object_id"], b["revision"], b["action"], b["event_id"], b["data_json"])
        for a, b in zip(hist1, hist2)
    ))
    live_db = td / "live_deleted.db"
    store3 = mod.StateStore(work_dir=work, db_path=live_db)
    store3.rebuild()
    before_del = store3.list_objects()
    live_db.unlink()
    store4 = mod.StateStore(work_dir=work, db_path=live_db)
    check("delete db -> empty projection", store4.status().get("objects") == 0)
    out3 = store4.rebuild()
    check("delete db -> rebuild recovers", out3.get("ok") is True and store4.list_objects() == before_del and store4.list_objects() == objs1)
    check("verify after rebuild clean", store4.verify().get("ok") is True, str(store4.verify()))

    # Legacy files and old orchestrator facts table remain untouched.
    work_legacy = td / "work_legacy"
    work_legacy.mkdir(parents=True)
    (work_legacy / "facts.jsonl").write_text('{"id":"legacy-f1","kind":"host","text":"old"}\n', encoding="utf-8")
    (work_legacy / "coverage.json").write_text('{"methods":{"x":"covered"}}', encoding="utf-8")
    ldb = work_legacy / "orchestrator.db"
    lconn = sqlite3.connect(str(ldb))
    lconn.execute("CREATE TABLE facts (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT, ts REAL, kind TEXT, status TEXT, data TEXT)")
    lconn.execute("INSERT INTO facts(code, ts, kind, status, data) VALUES('a-01', 1, 'host', 'observed', 'legacy-row')")
    lconn.commit(); lconn.close()
    legacy_shop = mod.StateStore(work_dir=work_legacy, db_path=ldb)
    raw = copy.deepcopy(envelopes()[0]); raw["object_id"] = "obs-legacy"
    legacy_shop.append_object(raw)
    legacy_shop.rebuild()
    lconn = sqlite3.connect(str(ldb))
    legacy_count = lconn.execute("SELECT COUNT(*) FROM facts WHERE data='legacy-row'").fetchone()[0]
    lconn.close()
    check("old facts table preserved", legacy_count == 1)
    check("old facts.jsonl untouched", (work_legacy / "facts.jsonl").read_text(encoding="utf-8") == '{"id":"legacy-f1","kind":"host","text":"old"}\n')
    check("old coverage.json untouched", (work_legacy / "coverage.json").read_text(encoding="utf-8") == '{"methods":{"x":"covered"}}')

    # Duplicate and corrupt log behavior (on copies).
    def copy_work(name: str) -> Path:
        dst = td / name
        (dst / "telemetry").mkdir(parents=True)
        (dst / "telemetry" / "events.jsonl").write_text((work / "telemetry" / "events.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
        (dst / "telemetry" / "run.json").write_text((work / "telemetry" / "run.json").read_text(encoding="utf-8"), encoding="utf-8")
        return dst
    wdup = copy_work("work_dup")
    lines = (wdup / "telemetry" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    first_state = next(l for l in lines if '"state_object_appended"' in l)
    with (wdup / "telemetry" / "events.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(first_state + "\n")
    dup_store = mod.StateStore(work_dir=wdup, db_path=wdup / "orchestrator.db")
    outdup = dup_store.rebuild()
    check("duplicate state event skipped", outdup.get("ok") is True and outdup.get("duplicates_skipped") == 1, str(outdup))
    check("duplicate event validator flags log", mod._telemetry._validate_work(wdup, strict=False).get("ok") is False)
    wbad = copy_work("work_bad")
    with (wbad / "telemetry" / "events.jsonl").open("a", encoding="utf-8") as fh:
        fh.write("{broken-json}\n")
    bad_store = mod.StateStore(work_dir=wbad, db_path=wbad / "orchestrator.db")
    outbad = bad_store.rebuild()
    check("corrupt line reported", outbad.get("ok") is False and len(outbad.get("bad_lines", [])) == 1, str(outbad))
    wtamper = copy_work("work_tamper")
    tlines = (wtamper / "telemetry" / "events.jsonl").read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(tlines):
        ev = json.loads(line)
        if ev.get("event_type") == "state_object_appended":
            ev["payload"]["object"]["status"] = "tampered"
            tlines[idx] = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
            break
    (wtamper / "telemetry" / "events.jsonl").write_text("\n".join(tlines) + "\n", encoding="utf-8")
    tstore = mod.StateStore(work_dir=wtamper, db_path=wtamper / "orchestrator.db")
    outtamper = tstore.rebuild()
    check("tampered content_hash rejected", outtamper.get("ok") is False and "content_hash_mismatch" in json.dumps(outtamper), str(outtamper))

    # BOOT freshness helper.
    good = envelopes()[0]
    check("freshness current boot true", mod.is_fresh_for_boot(good, "boot-a") is True)
    check("freshness old boot false", mod.is_fresh_for_boot(good, "boot-b") is False)
    check("freshness missing boot false", mod.is_fresh_for_boot({**good, "boot_id": ""}, "boot-a") is False)
    indep = {**good, "boot_id": "boot-old", "scope": {"environment_independent": True}}
    check("freshness env-independent opt-in", mod.is_fresh_for_boot(indep, "boot-new", allow_environment_independent=False) is False and mod.is_fresh_for_boot(indep, "boot-new", allow_environment_independent=True) is True)

    # CLI smoke on a fresh work dir.
    work_cli = td / "work_cli"
    env = dict(os.environ)
    env.update({"TBENCH_WORK_DIR": str(work_cli), "TBENCH_RUN_STARTED": "1798014000"})
    payload = json.dumps({
        "object_id": "obs-cli", "object_type": "observation", "status": "observed",
        "challenge_id": "a-01", "boot_id": "boot-cli",
        "source": {"actor": "main", "kind": "tool"}, "payload": {"claim": "cli test"},
    })
    p = subprocess.run([sys.executable, str(STATE_PATH), "append", "--work", str(work_cli)],
                       input=payload, capture_output=True, text=True, env=env, timeout=20)
    check("CLI append works", p.returncode == 0 and json.loads(p.stdout).get("ok") is True, p.stdout + p.stderr)
    for cmd in (["status", "--work", str(work_cli)], ["list", "--work", str(work_cli)],
                ["get", "--work", str(work_cli), "--id", "obs-cli"],
                ["rebuild", "--work", str(work_cli)], ["verify", "--work", str(work_cli)]):
        p = subprocess.run([sys.executable, str(STATE_PATH)] + cmd, capture_output=True, text=True, env=env, timeout=20)
        check("CLI " + cmd[0] + " works", p.returncode == 0, p.stdout[:300] + p.stderr[:300])
    p = subprocess.run([sys.executable, str(STATE_PATH), "promote", "--work", str(work_cli), "--id", "obs-cli", "--status", "confirmed"],
                       capture_output=True, text=True, env=env, timeout=20)
    check("CLI promote rejects non-fact", p.returncode == 1 and "not_fact" in p.stdout, p.stdout + p.stderr)

    print(f"{PASS}/{PASS} state-store checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
