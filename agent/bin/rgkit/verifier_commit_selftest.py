#!/usr/bin/env python3
"""Offline checks for independent verifier + commit governance / ledger."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "bin" / "verifier_commit.py"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


class FakeTransport:
    def __init__(self, *, status="available", boot="boot-1", submit_result=None, submit_exc=None,
                 start_boot=None, query_result=None):
        self.container_status = status
        self.boot_id = boot
        self.submit_result = submit_result if submit_result is not None else {"correct": True, "duplicate": False, "awarded": 100}
        self.submit_exc = submit_exc
        self.start_boot = start_boot
        self.query_result = query_result if query_result is not None else {"accepted": True}
        self.start_calls = 0
        self.submit_calls = 0
        self.query_calls = 0

    def state(self, code):
        return {"container_status": self.container_status, "boot_id": self.boot_id}

    def start(self, code):
        self.start_calls += 1
        self.container_status = "available"
        if self.start_boot is not None:
            self.boot_id = self.start_boot
        return {"ok": True}

    def submit(self, code, flag):
        self.submit_calls += 1
        if self.submit_exc is not None:
            raise self.submit_exc
        if callable(self.submit_result):
            return self.submit_result(code, flag)
        return dict(self.submit_result)

    def query_status(self, code):
        self.query_calls += 1
        return dict(self.query_result)


def main() -> int:
    sys.path.insert(0, str(ROOT / "bin"))
    import verifier_commit as vc
    import telemetry as tel

    td = Path(tempfile.mkdtemp(prefix="verifier_commit_test_"))
    work = td / "work"
    work.mkdir(parents=True)
    os.environ["TBENCH_RUN_STARTED"] = "1798017000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_MAX_SECONDS"] = "3600"
    os.environ["TBENCH_WORK_DIR"] = str(work)
    os.environ.pop("AUTO_START_BEFORE_SUBMIT", None)
    ledger = td / "submissions.jsonl"
    db = work / "orchestrator.db"

    def ev(boot="boot-1", target="10.0.0.1:80", source_id="main", raw="raw/1", h="sha256:aaa"):
        return {
            "evidence_id": "ev-" + h.split(":")[-1], "type": "http_response", "raw_ref": raw,
            "response_hash": h, "boot_id": boot, "target": target, "source_id": source_id,
        }

    def cand(code="g-01", flag="flag{<TEST_COMMIT_SECRET_123>}", source="main_direct", boot="boot-1",
             target="10.0.0.1:80", evidence=None, **kw):
        c = {
            "challenge_id": code, "code": code, "flag": flag, "source": source,
            "boot_id": boot, "target": target, "actor": kw.pop("actor", "main"),
            "evidence": evidence if evidence is not None else [ev(boot=boot or "boot-1", target=target)],
        }
        c.update(kw)
        return c

    # 1) Candidate grading.
    check("grade L0", vc.classify_candidate(cand(), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L0")
    check("grade L1", vc.classify_candidate(cand(source="worker", actor="worker-1"), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L1")
    check("grade L2 cached", vc.classify_candidate(cand(source="cached"), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L2")
    check("grade L2 old boot", vc.classify_candidate(cand(boot="boot-old"), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L2")
    check("grade L2 missing boot", vc.classify_candidate(cand(boot=""), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L2")
    check("grade L2 target mismatch", vc.classify_candidate(cand(target="10.0.0.2:80"), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L2")
    l3 = vc.classify_candidate(cand(source="unknown"), current_boot="boot-1", current_target="10.0.0.1:80")
    check("grade L3 unknown blocked", l3["level"] == "L3" and l3["blocked"] is True)
    check("grade L3 conflict", vc.classify_candidate(cand(conflict=True), current_boot="boot-1", current_target="10.0.0.1:80")["level"] == "L3")

    # 2) Independent verifier statuses.
    ver = vc.IndependentVerifier()
    p0 = ver.verify(cand(), current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier L0 fresh raw evidence -> PARTIAL", p0["status"] == "PARTIAL" and "not_independently_verified" in p0["limitations"], str(p0))
    for k in ("verification_id", "target_object_id", "status", "method", "evidence_refs", "scope", "limitations", "verified_at"):
        check(f"verification field {k}", k in p0, str(p0))
    indep = cand(source="worker", actor="worker-1", verified_by="verifier-1", verification_method="independent_reproduction",
                 evidence=[ev(boot="boot-1", target="10.0.0.1:80", source_id="worker-1", h="sha256:bbb")])
    pv = ver.verify(indep, current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier independent -> VERIFIED", pv["status"] == "VERIFIED" and pv.get("independent") is True, str(pv))
    stale = ver.verify(cand(evidence=[ev(boot="boot-old")]), current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier stale evidence -> UNVERIFIED", stale["status"] == "UNVERIFIED" and "stale_or_missing_boot_evidence" in stale["limitations"], str(stale))
    noev = ver.verify(cand(evidence=[]), current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier no evidence -> UNVERIFIED", noev["status"] == "UNVERIFIED", str(noev))
    refonly = ver.verify(cand(evidence=["ev-1"]), current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier reference-only not fresh proof", refonly["status"] == "UNVERIFIED", str(refonly))
    check("verifier conflict -> CONTRADICTED", ver.verify(cand(conflict=True), current_boot="boot-1", current_target="10.0.0.1:80")["status"] == "CONTRADICTED")
    check("verifier failed -> FAILED", ver.verify(cand(verification_failed=True), current_boot="boot-1", current_target="10.0.0.1:80")["status"] == "FAILED")
    check("verifier blocked -> BLOCKED", ver.verify(cand(blocked=True), current_boot="boot-1", current_target="10.0.0.1:80")["status"] == "BLOCKED")
    same_ver = ver.verify(cand(source="worker", actor="worker-1", verified_by="worker-1", verification_method="independent_reproduction"), current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier same actor/verifier not independent", same_ver["status"] == "PARTIAL" and "same_verifier_as_actor" in same_ver["limitations"], str(same_ver))
    cached_ev = [ev(h="sha256:same"), ev(h="sha256:same", source_id="other")]
    shared = ver.verify(cand(source="worker", actor="worker-1", verified_by="verifier-1", verification_method="independent_reproduction", evidence=cached_ev), current_boot="boot-1", current_target="10.0.0.1:80")
    check("verifier shared response collapses independence", shared["status"] == "PARTIAL" and "single_source" in shared["limitations"], str(shared))

    # 3) Commit flow: L0 fast path ACCEPTED + idempotency + no raw flag stored.
    gw = vc.CommitGateway(work_dir=work, db_path=db, ledger_path=ledger, auto_start=False)
    raw_flag = "flag{<TEST_COMMIT_SECRET_123>}"
    st = {"container_status": "available", "current_boot": "boot-1", "current_target": "10.0.0.1:80",
          "is_completed": False, "flag_total": 2, "solved_flags": 0, "state_version": 7}
    tr = FakeTransport()
    c1 = cand(code="g-01", flag=raw_flag, idempotency_key="idem-1", expected_state_version=7)
    r1 = gw.submit_candidate(c1, st, tr)
    check("L0 fast submit ACCEPTED", r1.get("ok") is True and r1.get("decision") == "ACCEPTED" and r1.get("state") == "ACCEPTED", str(r1)[:500])
    states = [h["state"] for h in r1["commit"]["history"]]
    check("state machine history order", states == ["CANDIDATE", "VALIDATING", "READY", "SUBMITTING", "ACCEPTED"], str(states))
    check("transport submit called once", tr.submit_calls == 1)
    # idempotent repeat
    r2 = gw.submit_candidate(c1, st, tr)
    check("idempotent repeat no second submit", r2.get("decision") == "idempotent_existing" and r2.get("state") == "ACCEPTED" and tr.submit_calls == 1, str(r2)[:400])
    # duplicate same flag with new key rejected
    cdup = cand(code="g-01", flag=raw_flag, idempotency_key="idem-dup")
    rdup = gw.submit_candidate(cdup, st, tr)
    check("duplicate scored flag rejected", rdup.get("ok") is False and rdup.get("state") == "REJECTED" and any(x["code"] == "duplicate_scored_flag" for x in rdup.get("reasons", [])), str(rdup)[:500])
    check("duplicate rejected before transport", tr.submit_calls == 1)
    # multi-flag distinct second flag allowed
    tr2 = FakeTransport()
    st2 = dict(st, solved_flags=1)
    r3 = gw.submit_candidate(cand(code="g-01", flag="flag{<TEST_COMMIT_SECRET_456>}", idempotency_key="idem-2"), st2, tr2)
    check("multi-flag second distinct flag ACCEPTED", r3.get("ok") is True and r3.get("state") == "ACCEPTED", str(r3)[:400])
    check("ledger two correct flags", gw.ledger_counters("g-01")["correct"] == 2 and len(gw.ledger_counters("g-01")["flags"]) == 2)
    # raw flag absent from ledger/events/DB
    events_text = (work / "telemetry" / "events.jsonl").read_text(encoding="utf-8")
    ledger_text = ledger.read_text(encoding="utf-8")
    check("no raw flag in ledger", raw_flag not in ledger_text and "TEST_COMMIT_SECRET_456" not in ledger_text)
    check("no raw flag in events", raw_flag not in events_text and "TEST_COMMIT_SECRET_456" not in events_text)
    conn = sqlite3.connect(str(db))
    dump = " ".join(str(r) for r in conn.execute("SELECT * FROM commit_records").fetchall()) + " " + " ".join(str(r) for r in conn.execute("SELECT * FROM commit_history").fetchall())
    conn.close()
    check("no raw flag in commit DB", raw_flag not in dump and "TEST_COMMIT_SECRET_456" not in dump)
    check("events include verification/completion", "verification_completed" in events_text and "commit_state_changed" in events_text)
    check("event log strict clean", tel._validate_work(work, strict=True).get("ok") is True, str(tel._validate_work(work, strict=True)))

    # 4) Wrong cap.
    wst = dict(st, current_boot="boot-w")
    trw = FakeTransport(boot="boot-w", submit_result={"correct": False, "duplicate": False})
    w1 = gw.submit_candidate(cand(code="g-02", flag="flag{<TEST_WRONG_1>}", boot="boot-w"), wst, trw)
    check("first wrong -> WRONG", w1.get("state") == "WRONG" and w1.get("ok") is False, str(w1)[:400])
    w2 = gw.submit_candidate(cand(code="g-02", flag="flag{<TEST_WRONG_2>}", boot="boot-w"), wst, trw)
    check("second wrong -> WRONG", w2.get("state") == "WRONG", str(w2)[:400])
    calls_before = trw.submit_calls
    w3 = gw.submit_candidate(cand(code="g-02", flag="flag{<TEST_WRONG_3>}", boot="boot-w"), wst, trw)
    check("third wrong refused by wrong_cap before transport", w3.get("state") == "REJECTED" and any(x["code"] == "wrong_cap" for x in w3.get("reasons", [])) and trw.submit_calls == calls_before, str(w3)[:500])
    check("ledger wrong cap counters", gw.ledger_counters("g-02")["wrong"] == 2 and gw.ledger_counters("g-02")["wrong_recent"] == 2)

    # 5) Instance stopped default no auto-start.
    st_stop = dict(st, container_status="stopped", current_boot="boot-s")
    tr_s = FakeTransport(status="stopped", boot="boot-s")
    rs = gw.submit_candidate(cand(code="g-03", flag="flag{<TEST_STOP_1>}", boot="boot-s"), st_stop, tr_s)
    check("stopped default -> REJECTED no_instance", rs.get("state") == "REJECTED" and tr_s.start_calls == 0 and tr_s.submit_calls == 0 and any(x["code"] == "instance_not_available" for x in rs.get("reasons", [])), str(rs)[:400])
    check("no_instance logged to ledger", any(r.get("verdict") == "no_instance" and r.get("code") == "g-03" for r in gw.ledger_rows()))

    # 6) Auto-start opt-in.
    gw_auto = vc.CommitGateway(work_dir=work, db_path=db, ledger_path=ledger, auto_start=True)
    st_same = dict(st, container_status="stopped", current_boot="boot-s")
    tr_a = FakeTransport(status="stopped", boot="boot-s")
    ra = gw_auto.submit_candidate(cand(code="g-04", flag="flag{<TEST_AUTO_1>}", boot="boot-s"), st_same, tr_a)
    check("auto-start same boot ACCEPTED", ra.get("ok") is True and ra.get("state") == "ACCEPTED" and tr_a.start_calls == 1 and tr_a.submit_calls == 1 and ra.get("boot_before") == "boot-s" and ra.get("boot_after") == "boot-s", str(ra)[:500])
    # auto-start boot changed rejects stale candidate
    st_same2 = dict(st, container_status="stopped", current_boot="boot-s2")
    tr_b = FakeTransport(status="stopped", boot="boot-s2", start_boot="boot-new")
    rb = gw_auto.submit_candidate(cand(code="g-05", flag="flag{<TEST_AUTO_2>}", boot="boot-s2"), st_same2, tr_b)
    check("auto-start boot changed rejects", rb.get("state") == "REJECTED" and any(x["code"] == "boot_changed_after_start" for x in rb.get("reasons", [])) and tr_b.start_calls == 1 and tr_b.submit_calls == 0, str(rb)[:500])
    check("boot before/after recorded in commit", rb["commit"]["boot_before"] == "boot-s2" and rb["commit"]["boot_after"] == "boot-new")

    # 7) L2 cached/old-boot requires VERIFIED; PARTIAL rejected, VERIFIED fresh accepted.
    st_l2 = dict(st, current_boot="boot-l2")
    tr_l2 = FakeTransport(boot="boot-l2")
    cached_partial = cand(code="g-06", flag="flag{<TEST_L2_1>}", source="cached", boot="boot-l2", actor="worker-1",
                          evidence=[ev(boot="boot-l2")])
    r_l2_rej = gw.submit_candidate(cached_partial, st_l2, tr_l2)
    check("L2 PARTIAL rejected reverify_required", r_l2_rej.get("state") == "REJECTED" and any(x["code"] == "reverify_required" for x in r_l2_rej.get("reasons", [])) and tr_l2.submit_calls == 0, str(r_l2_rej)[:500])
    cached_verified = cand(code="g-06", flag="flag{<TEST_L2_2>}", source="cached", boot="boot-l2", actor="worker-1",
                           verified_by="verifier-1", verification_method="independent_reproduction",
                           evidence=[ev(boot="boot-l2", source_id="worker-1", h="sha256:l2")])
    r_l2_ok = gw.submit_candidate(cached_verified, st_l2, tr_l2)
    check("L2 VERIFIED fresh accepted", r_l2_ok.get("ok") is True and r_l2_ok.get("state") == "ACCEPTED" and tr_l2.submit_calls == 1, str(r_l2_ok)[:500])
    # L3 unknown blocked before transport.
    tr_l3 = FakeTransport(boot="boot-l3")
    st_l3 = dict(st, current_boot="boot-l3")
    r_l3 = gw.submit_candidate(cand(code="g-07", flag="flag{<TEST_L3_1>}", source="unknown", boot="boot-l3"), st_l3, tr_l3)
    check("L3 rejected untrusted", r_l3.get("state") == "REJECTED" and any(x["code"] == "untrusted_candidate" for x in r_l3.get("reasons", [])) and tr_l3.submit_calls == 0, str(r_l3)[:500])
    # state version conflict & completed.
    tr_v = FakeTransport(boot="boot-v")
    st_v = dict(st, container_status="available", current_boot="boot-v", state_version=9)
    r_v = gw.submit_candidate(cand(code="g-08", flag="flag{<TEST_V_1>}", boot="boot-v", expected_state_version=8), st_v, tr_v)
    check("state version conflict rejected", r_v.get("state") == "REJECTED" and any(x["code"] == "state_version_conflict" for x in r_v.get("reasons", [])), str(r_v)[:400])
    st_done = dict(st_v, is_completed=True)
    r_done = gw.submit_candidate(cand(code="g-08", flag="flag{<TEST_V_2>}", boot="boot-v"), st_done, tr_v)
    check("completed challenge rejected", r_done.get("state") == "REJECTED" and any(x["code"] == "challenge_completed" for x in r_done.get("reasons", [])), str(r_done)[:400])
    # verification contradicted rejected.
    r_con = gw.submit_candidate(cand(code="g-08", flag="flag{<TEST_V_3>}", boot="boot-v", conflict=True), st_v, tr_v)
    check("conflicted candidate rejected", r_con.get("state") == "REJECTED" and tr_v.submit_calls == 0, str(r_con)[:400])

    # 8) UNKNOWN_RESULT timeout + reconcile before retry.
    tr_to = FakeTransport(boot="boot-1", submit_exc=vc.TransportTimeout("timeout"))
    c_to = cand(code="g-09", flag="flag{<TEST_TIMEOUT_1>}", idempotency_key="idem-to")
    r_to = gw.submit_candidate(c_to, st, tr_to)
    check("timeout -> UNKNOWN_RESULT", r_to.get("state") == "UNKNOWN_RESULT" and r_to.get("ok") is False and tr_to.submit_calls == 1, str(r_to)[:500])
    check("timeout ledger state_error", any(r.get("verdict") == "state_error" and r.get("code") == "g-09" for r in gw.ledger_rows()))
    r_to2 = gw.submit_candidate(c_to, st, tr_to)
    check("retry while UNKNOWN_RESULT requires reconcile", r_to2.get("decision") == "requires_reconcile" and tr_to.submit_calls == 1, str(r_to2)[:500])
    tr_to.query_result = {"accepted": True, "verdict": "correct"}
    rec = gw.reconcile_unknown(r_to["commit_id"], tr_to)
    check("reconcile accepted -> ACCEPTED", rec.get("ok") is True and rec.get("state") == "ACCEPTED" and tr_to.query_calls == 1, str(rec)[:400])
    rec2 = gw.reconcile_unknown(r_to["commit_id"], tr_to)
    check("reconcile ACCEPTED idempotent/not unknown", rec2.get("ok") is False and "state_not_unknown" in str(rec2.get("error")), str(rec2)[:300])

    # 9) CLI smoke (offline only).
    env = dict(os.environ); env["TBENCH_WORK_DIR"] = str(work)
    cpath = td / "cand.json"; spath = td / "state.json"
    cpath.write_text(json.dumps(cand(code="g-cli", flag="flag{<TEST_CLI_1>}", boot="boot-1")), encoding="utf-8")
    spath.write_text(json.dumps(st), encoding="utf-8")
    for args in (
        ["classify", "--candidate", str(cpath), "--current-boot", "boot-1", "--current-target", "10.0.0.1:80"],
        ["verify", "--candidate", str(cpath), "--current-boot", "boot-1", "--current-target", "10.0.0.1:80"],
        ["policy-check", "--candidate", str(cpath), "--state", str(spath), "--work", str(work), "--db", str(db), "--ledger", str(ledger)],
        ["ledger-status", "--work", str(work), "--ledger", str(ledger), "--code", "g-01"],
        ["commit-show", "--work", str(work), "--db", str(db), "--id", r1["commit_id"]],
    ):
        p = subprocess.run([sys.executable, str(MODULE)] + args, capture_output=True, text=True, env=env, timeout=20)
        check("CLI " + args[0], p.returncode == 0, p.stdout[:300] + p.stderr[:300])

    print(f"{PASS}/{PASS} verifier-commit checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
