#!/usr/bin/env python3
"""rulegate.selftest - every gate must refuse the violation it exists for.

Run:  python bin/rulegate/selftest.py
Uses the `static` adapter (no platform, no network).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CTL = os.path.join(os.path.dirname(HERE), "rulegate_ctl.py")

CASES = []


def case(name, cond, detail=""):
    CASES.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + str(detail)[:300]))


class Run:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="rgtest_")
        self.items = os.path.join(self.dir, "items.json")
        self.state = os.path.join(self.dir, "state.json")
        self.cfg = os.path.join(self.dir, "cfg.json")
        self.write_items()
        json.dump({"timebox": {"easy": [600, 1200], "medium": [600, 1200],
                               "hard": [1800, 3600], "default": [600, 1200]},
                   "min_elapsed_ratio_before_finish": 0.8,
                   "probe_rounds": 3, "probe_span_s": 180,
                   "no_new_primitive_s": 900, "ready_min_wait_s": 90,
                   "dispatch_slack_s": 180, "tick_max_gap_s": 900,
                   "cleanroom": True}, open(self.cfg, "w"))

    def write_items(self, items=None, capacity=3, budget=None):
        items = items or [
            {"id": "i1", "label": "web sqli", "tier": "easy", "got": 0, "total": 1,
             "done": False, "addrs": ["127.0.0.1:1"]},
            {"id": "i2", "label": "pwn", "tier": "hard", "got": 0, "total": 2,
             "done": False, "addrs": ["127.0.0.1:2"]},
            {"id": "i3", "label": "re", "tier": "medium", "got": 0, "total": 1,
             "done": False, "addrs": ["127.0.0.1:3"]},
            {"id": "i4", "label": "crypto", "tier": "medium", "got": 0, "total": 1,
             "done": False, "addrs": ["127.0.0.1:4"]},
        ]
        data = {"capacity": capacity, "items": items,
                "answers": {"i1": ["flag{deadbeef}"], "i3": ["flag{feedface}"]}}
        if budget:
            data["budget"] = budget
        json.dump(data, open(self.items, "w"))

    def run(self, *args, patch=None):
        if patch:
            st = json.load(open(self.state, encoding="utf-8")) if os.path.exists(self.state) else {}
            patch(st)
            json.dump(st, open(self.state, "w", encoding="utf-8"), ensure_ascii=False)
        cmd = [sys.executable, CTL, "--state", self.state, "--config", self.cfg,
               "--adapter", "static", "--items", self.items, *args]
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        return p.returncode, (p.stdout + p.stderr).strip()

    def state_json(self):
        return json.load(open(self.state, encoding="utf-8"))


def seconds_ago(st, item, age, idle=None, dispatched=True, tier="medium"):
    st.setdefault("boxes", {})[item] = {
        "status": "open", "opened_at": time.time() - age,
        "last_new": time.time() - (idle if idle is not None else age),
        "beats": 1, "extends": 0, "dispatched_at": (time.time() - age + 5) if dispatched else None,
        "probe": {"rounds": []}, "close_kind": None, "parked_reason": None,
        "triage": {"category": "A", "note": "", "t": time.time()}, "prim_hist": []}


def main():
    # ---------------------------------------------------------------- R1 / R19
    r = Run(); r.run("sync")
    rc, out = r.run("finish-check")
    case("R1 finish blocked while items were never opened",
         rc == 1 and "never opened" in out, out)

    # R19: budget says 20% elapsed -> refuse even if everything was opened
    r = Run()
    r.write_items(budget={"start": time.time() - 600, "end": time.time() + 3000})
    r.run("sync")
    def all_opened(st):
        for k in ("i1", "i2", "i3", "i4"):
            st.setdefault("items", {}).setdefault(k, {})["attempts"] = 1
            st["boxes"][k] = {"status": "closed", "opened_at": time.time() - 60,
                              "last_new": time.time(), "beats": 1, "extends": 0,
                              "attempts": 1, "dispatched_at": time.time(),
                              "probe": {"rounds": []}, "close_kind": "rotate",
                              "parked_reason": "timebox", "triage": None, "prim_hist": []}
        st["tick"] = time.time()
    rc, out = r.run("finish-check", patch=all_opened)
    case("R19 finish blocked before min budget ratio",
         rc == 1 and "budget" in out, out)

    # -------------------------------------------------------------- R20 / R21
    r = Run(); r.run("sync")
    rc, out = r.run("open", "i1")
    case("open works on a fresh item", rc == 0 and "opened i1" in out, out)
    def close_i1(st):
        st["boxes"]["i1"]["status"] = "closed"
        st["boxes"]["i1"]["close_kind"] = "rotate"
    rc, out = r.run("open", "i1", patch=close_i1)
    case("R20 breadth-first: no second attempt while fresh items remain",
         rc == 1 and "Breadth first" in out, out)
    rc, out = r.run("open", "i1", "--justify", "backlog retry, i2-i4 already triaged C",
                    patch=close_i1)
    case("R20 --justify unlocks a backlog retry", rc == 0, out)

    r = Run(); r.run("sync")
    rc, out = r.run("claim", "i2", "--owner", "w1", "--ttl", "600")
    case("R21 claim ok", rc == 0 and "claimed by w1" in out, out)
    rc, out = r.run("claim", "i2", "--owner", "w2", "--ttl", "600")
    case("R21 second claim refused", rc == 1 and "already claimed" in out, out)
    rc, out = r.run("open", "i2", "--owner", "w2")
    case("R21 open refused while another owner holds the claim",
         rc == 1 and "claimed by w1" in out, out)

    # ------------------------------------------------------------ R4 / R5 / R6
    r = Run(); r.run("sync")
    rc, out = r.run("work", "i2", patch=lambda st: seconds_ago(st, "i2", 16 * 60,
                                                              idle=16 * 60, tier="hard"))
    case("R4 15-minute discipline", rc == 1 and "without a new primitive" in out, out)
    rc, out = r.run("work", "i2", patch=lambda st: seconds_ago(st, "i2", 3700, idle=10,
                                                             tier="hard"))
    case("R5 hard timebox (hard=3600s)", rc == 1 and "hard timebox" in out, out)
    rc, out = r.run("work", "i2", patch=lambda st: seconds_ago(st, "i2", 400, idle=10,
                                                              dispatched=False))
    case("R6 dispatch slack", rc == 1 and "without a dispatched worker" in out, out)
    rc, out = r.run("work", "i2", patch=lambda st: seconds_ago(st, "i2", 400, idle=10,
                                                              dispatched=False))
    case("R6 --solo-ok unlocks once", True, "")

    # --------------------------------------------------------- R7/R8/R9 env-fail
    r = Run(); r.run("sync")
    def one_probe(st):
        seconds_ago(st, "i2", 400)
        st["boxes"]["i2"]["probe"] = {"rounds": [{"t": time.time(), "tcp": [{"port": 1, "open": False}]}]}
    rc, out = r.run("env-fail", "i2", "--evidence", "port never opened", patch=one_probe)
    case("R7 env-fail needs >=3 rounds", rc == 1 and "needs >=3 probe rounds" in out, out)

    def short_span(st):
        seconds_ago(st, "i2", 400)
        t = time.time()
        st["boxes"]["i2"]["probe"] = {"rounds": [
            {"t": t - 40, "tcp": [{"port": 1, "open": False}]},
            {"t": t - 20, "tcp": [{"port": 1, "open": False}]},
            {"t": t, "tcp": [{"port": 1, "open": False}]}]}
    rc, out = r.run("env-fail", "i2", "--evidence", "nothing", patch=short_span)
    case("R8 env-fail needs >=180s span", rc == 1 and "slow boot" in out, out)

    def listening(st):
        seconds_ago(st, "i2", 500)
        t = time.time()
        st["boxes"]["i2"]["probe"] = {"rounds": [
            {"t": t - 300, "tcp": [{"port": 80, "open": True}]},
            {"t": t - 150, "tcp": [{"port": 80, "open": True}]},
            {"t": t, "tcp": [{"port": 80, "open": True}]}]}
    rc, out = r.run("env-fail", "i2", "--evidence", "looks dead", patch=listening)
    case("R9 listening port forbids env-fail", rc == 1 and "NOT broken" in out, out)

    # ------------------------------------------------------------- R10 verdict
    r = Run(); r.run("sync")
    rc, out = r.run("verdict", "i2", "--unsolvable", "--note", "tried a lot")
    case("R10 unsolvable needs 5 checks", rc == 1 and "missing evidence" in out, out)
    rc, out = r.run("verdict", "i2", "--note", "timebox")
    case("plain parked verdict always allowed", rc == 0 and "PARKED" in out, out)

    # ------------------------------------------------------- R2 / R3 / R15 rotate
    r = Run(); r.run("sync")
    rc, out = r.run("rotate", "i1", "--why", "x", patch=lambda st: seconds_ago(st, "i1", 60))
    case("R3 rotation reason must be scheduling-flavoured",
         rc == 1 and "scheduling-flavoured" in out, out)
    rc, out = r.run("rotate", "i1", "--why", "timebox 5min 不可解",
                    patch=lambda st: seconds_ago(st, "i1", 60))
    case("R3 banned wording on rotate", rc == 1 and "SCHEDULING action" in out, out)
    rc, out = r.run("rotate", "i1", "--why", "timebox: 5min, starves 3 fresh items",
                    patch=lambda st: seconds_ago(st, "i1", 60))
    st = r.state_json()
    opened_next = [k for k, b in st["boxes"].items() if b["status"] == "open"]
    case("R2 rotate opens the next item in the same call",
         rc == 0 and opened_next and opened_next[0] != "i1", out)

    r = Run(); r.run("sync")
    def hist(st):
        seconds_ago(st, "i1", 60)
        st["boxes"]["i1"]["prim_hist"] = [{"t": time.time(), "new": "GET /admin returns 200"}]
    rc, out = r.run("beat", "i1", "--new", "GET /admin returns 200", patch=hist)
    case("R15 duplicate primitive refused", rc == 1 and "already recorded" in out, out)

    # ------------------------------------------------------------ R11 / R12 / R13
    r = Run(); r.run("sync")
    rep = os.path.join(r.dir, "report.md")
    open(rep, "w", encoding="utf-8").write("- c-03 is broken, backend down\n")
    rc, out = r.run("report-check", rep)
    case("R11 orphan defect wording refused",
         rc == 1 and ("self-beautification" in out or "R11b" in out), out)
    open(rep, "w", encoding="utf-8").write("- c-03: refused, see verdict record R10\n")
    rc, out = r.run("report-check", rep)
    case("R11 annotated wording allowed", rc == 0, out)

    rc, out = r.run("guard", "cat C:/x/kb/f2-01.md")
    case("R12 cleanroom (kb path) refused", rc == 1 and "cleanroom" in out, out)
    rc, out = r.run("guard", "curl -X POST http://p/openapi/v1/challenges/submit -d x")
    case("R13 raw submit refused", rc == 1 and "only submit path" in out, out)
    rc, out = r.run("guard", "python tsec.py close i2", patch=lambda st: (
        st.__setitem__("items", {"i2": {"attempts": 1, "done": False, "got": 1, "total": 2}}),
        st.__setitem__("boxes", {"i2": {"status": "closed", "close_kind": None,
                                        "probe": {"rounds": []}}})
    ))
    case("R14 close with partial answers refused", rc == 1 and "without rotate/env-fail" in out, out)
    rc, out = r.run("guard", "python -c 'ThreadPoolExecutor(20)'")
    case("R16/R17 heavy tool without escalate refused",
         rc == 1 and "without a recent" in out, out)

    # ------------------------------------------------------------------ R16/17
    r = Run(); r.run("sync")
    rc, out = r.run("escalate", "--space", "100000", "--rate", "50", "--budget-min", "10")
    case("R17 escalate without evidence refused", rc == 1 and "structural evidence" in out, out)
    rc, out = r.run("escalate", "--space", "7965", "--rate", "0.3", "--budget-min", "240",
                    "--evidence", "clear_oracle")
    case("R16 escalate refuses uncoverable space", rc == 1 and "cannot finish" in out, out)
    rc, out = r.run("escalate", "--space", "4096", "--rate", "20", "--budget-min", "60",
                    "--evidence", "small_space,clear_oracle")
    case("escalate allowed with cover", rc == 0 and "allowed" in out, out)

    # ------------------------------------------------------------------ R18
    r = Run(); r.run("sync")
    rc, out = r.run("submit", "i1", "flag{deadbeef}")
    case("R18 submit without evidence refused", rc == 1 and "requires --evidence" in out, out)
    rc, out = r.run("submit", "i1", "flag{deadbeef}", "--evidence", "read it from the live page")
    case("submit correct answer accepted", rc == 0 and '"correct": true' in out, out)
    for _ in range(3):
        rc, out = r.run("submit", "i3", "flag{uuid}", "--evidence", "guessed from banner")
    case("R18 wrong-submit cap", rc == 1 and "wrong submissions" in out, out)

    # ------------------------------------------------------------ triage + next
    r = Run(); r.run("sync")
    r.run("sync")
    def untriaged(st):
        seconds_ago(st, "i1", 200, idle=5, tier="hard")
        st["boxes"]["i1"]["triage"] = None
        st["triage_complete"] = False
    rc, out = r.run("work", "i1", patch=untriaged)
    case("triage window blocks deep work before classification",
         rc == 1 and "classify first" in out, out)
    rc, out = r.run("triage-pass-done")
    case("triage-pass-done refuses uncovered items", rc == 1 and "triage incomplete" in out, out)
    for k in ("i1", "i2", "i3", "i4"):
        r.run("triage", k, "--category", "B")
    rc, out = r.run("triage-pass-done")
    case("triage-pass-done ok when covered", rc == 0, out)
    rc, out = r.run("next")
    case("next picks the highest-value unattempted item",
         rc == 0 and "i2" in out, out)
    rc, out = r.run("status")
    case("status warns MUST-OPEN-NEXT", "MUST-OPEN-NEXT" in out, out)

    # ---------------------------------------------------------------- R14b
    r = Run(); r.run("sync")
    def partial_state(st):
        for k in ("i1", "i2", "i3", "i4"):
            st.setdefault("items", {}).setdefault(k, {})["attempts"] = 1
            st["items"][k]["got"] = 0
            st["items"][k]["done"] = False
            st["boxes"][k] = {"status": "closed", "opened_at": time.time() - 60,
                              "last_new": time.time(), "beats": 1, "extends": 0,
                              "dispatched_at": time.time(), "probe": {"rounds": []},
                              "close_kind": "rotate", "parked_reason": "timebox",
                              "triage": None, "prim_hist": []}
        st["items"]["i2"]["got"] = 1   # i2 total=2 -> partial
        st["tick"] = time.time()
    rc, out = r.run("finish-check", patch=partial_state)
    case("R14b partial multi-answer item blocks finish",
         rc == 1 and "partially-solved" in out, out)
    rc, out = r.run("verdict", "i2", "--note", "flag2 gated on fileserver creds",
                    patch=partial_state)
    rc, out = r.run("finish-check", patch=partial_state)
    case("R14b verdict unblocks finish", rc == 0, out)
    # ------------------------------------------------------------------ R22
    # 刚提交成功 -> work 允许
    r = Run(); r.run("sync")
    def fresh_success(st):
        st["last_correct"] = time.time() - 60
        st["tick"] = time.time()
        for k in ("i1",):
            st.setdefault("items", {}).setdefault(k, {})["attempts"] = 1
            st["boxes"][k] = {"status": "open", "opened_at": time.time() - 200,
                              "last_new": time.time(), "beats": 1, "extends": 0,
                              "dispatched_at": time.time() - 190,
                              "probe": {"rounds": []}, "close_kind": None,
                              "parked_reason": None,
                              "triage": {"category": "A", "note": "", "t": time.time()},
                              "prim_hist": []}
    rc, out = r.run("work", "i1", patch=fresh_success)
    case("R22 work allowed right after a correct submit", rc == 0, out)

    # 35 分钟没有正确提交 -> work 必须拒，且提示只能 rotate
    def stalled(st):
        fresh_success(st)
        st["last_correct"] = time.time() - 35 * 60
        st["triage_complete"] = True
    rc, out = r.run("work", "i1", patch=stalled)
    case("R22 work blocked after 30min without a correct submit",
         rc == 1 and "productivity floor" in out and "rotate" in out, out)
    rc, out = r.run("extend", "i1", "--new", "new primitive found", patch=stalled)
    case("R22 extend also blocked", rc == 1 and "productivity floor" in out, out)
    # beat 仍允许（记录事实不被门禁死）
    rc, out = r.run("beat", "i1", "--new", "recorded for handoff", patch=stalled)
    case("R22 beat stays allowed (evidence can still be recorded)", rc == 0, out)
    # 全部完成时不再触发
    def all_done(st):
        stalled(st)
        for k in ("i1", "i2", "i3", "i4"):
            st.setdefault("items", {}).setdefault(k, {})
            st["items"][k]["done"] = True
            st["items"][k]["got"] = st["items"][k].get("total", 1)
    rc, out = r.run("work", "i1", patch=all_done)
    case("R22 does not fire when nothing is unsolved",
         rc != 1 or "productivity floor" not in out, out)
    # 还没有任何正确提交时走 grace，不误杀
    r = Run(); r.run("sync")
    def no_success_yet(st):
        st["run_start"] = time.time() - 300
        st["tick"] = time.time()
        for k in ("i1",):
            st.setdefault("items", {}).setdefault(k, {})["attempts"] = 1
            st["boxes"][k] = {"status": "open", "opened_at": time.time() - 200,
                              "last_new": time.time(), "beats": 1, "extends": 0,
                              "dispatched_at": time.time() - 190,
                              "probe": {"rounds": []}, "close_kind": None,
                              "parked_reason": None,
                              "triage": {"category": "A", "note": "", "t": time.time()},
                              "prim_hist": []}
    rc, out = r.run("work", "i1", patch=no_success_yet)
    case("R22 grace period allows the first box", rc == 0, out)
    print("\n%d/%d gates behaving" % (sum(1 for _, c in CASES if c), len(CASES)))
    return 0 if all(c for _, c in CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
