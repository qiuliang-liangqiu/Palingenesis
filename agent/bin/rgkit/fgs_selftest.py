#!/usr/bin/env python3
"""rgkit.fgs selftest - the three invariants and the durable-id property.

Run: python bin/rgkit/fgs_selftest.py   (no network, no platform)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from rgkit.fgs import FGS  # noqa: E402

CASES = []


def case(name, cond, detail=""):
    CASES.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else " :: " + str(detail)[:240]))


def fresh():
    d = tempfile.mkdtemp(prefix="fgs_")
    return os.path.join(d, "fgs.jsonl")


def main():
    p = fresh()
    g = FGS(p)

    # I1 ---------------------------------------------------------------- facts
    try:
        g.add_fact("guess without proof", "")
        case("I1 fact needs evidence", False, "accepted empty evidence")
    except ValueError as e:
        case("I1 fact needs evidence", "I1" in str(e), e)
    f1 = g.add_fact("GET / -> 302 /login", "curl -i shows Location: /login", "triage", "high")
    case("I1 fact accepted with evidence", f1 == "F1", f1)

    # I2 ---------------------------------------------------------------- steps
    try:
        g.add_step("try sqli", [])
        case("I2 step needs a source fact", False, "accepted empty from")
    except ValueError as e:
        case("I2 step needs a source fact", "I2" in str(e), e)
    try:
        g.add_step("try sqli", ["F99"])
        case("I2 step rejects unknown fact", False, "accepted F99")
    except ValueError as e:
        case("I2 step rejects unknown fact", "unknown facts" in str(e), e)
    s1 = g.add_step("enumerate /admin /api", [f1], "http", 9)
    case("I2 step accepted", s1 == "S1", s1)

    # durable ids across processes ---------------------------------------
    g2 = FGS(p)                      # reload like a new CLI process would
    f2 = g2.add_fact("/admin -> 200 no auth", "GET /admin 200, 12KB table users")
    case("ids durable across reload", f2 == "F2", f2)

    # close + new fact edge ----------------------------------------------
    g2.close_step(s1, "done", [f2])
    g3 = FGS(p)
    case("close moves step to done", g3.g["steps"][s1]["status"] == "done")
    case("step -> produced fact edge recorded",
         g3.g["steps"][s1]["new_facts"] == [f2],
         g3.g["steps"][s1].get("new_facts"))

    # orphan facts -------------------------------------------------------
    s2 = g3.add_step("use F2 table names for union", [f2], "http", 8)
    g4 = FGS(p)
    orph = [f["id"] for f in g4.orphan_facts()]
    # F1 is consumed by S1, F2 is produced by S1 and consumed by S2 -> neither is orphan
    case("orphan detection (used facts are not orphan)",
         f1 not in orph and f2 not in orph, orph)

    # an unconsumed fact IS an orphan
    f_orph = g4.add_fact("stray observation nobody acts on",
                         "seen in a log line during triage")
    orph2 = [f["id"] for f in FGS(p).orphan_facts()]
    case("orphan detection (unconsumed fact flagged)", f_orph in orph2, orph2)

    # I3 digest cap ------------------------------------------------------
    for i in range(60):
        g4.add_fact("filler fact %d" % i, "evidence line for filler %d" % i)
    g5 = FGS(p)
    d = g5.digest(max_facts=10, max_steps=3)
    import re as _re
    sec, facts_shown = None, 0
    for line in d.splitlines():
        if line.startswith("## "):
            sec = line
            continue
        if sec and sec.startswith("## Facts") and _re.match(r"^\s+F\d+ ", line):
            facts_shown += 1
    case("I3 digest is bounded (facts section)", facts_shown <= 10,
         "facts shown=%d" % facts_shown)
    case("I3 digest states total", "Facts: " in d and "showing 10" in d,
         [l for l in d.splitlines() if l.startswith("## Facts")][:1])

    # stale steps --------------------------------------------------------
    g5.close_step(s2, "testing")
    # backdate the step so it looks 20 min old
    lines = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
    for e in lines:
        if e.get("kind") == "step" and e.get("id") == s2:
            e["t"] = time.time() - 1200
    open(p, "w", encoding="utf-8").write(
        "\n".join(json.dumps(e, ensure_ascii=False) for e in lines) + "\n")
    g6 = FGS(p)
    st = g6.stale_steps(900)
    case("stale step detected", any(s["id"] == s2 for s, _ in st), [s["id"] for s, _ in st])
    case("stale step in digest", "STALE" in g6.digest())

    # findings -----------------------------------------------------------
    try:
        g6.add_finding("weak pw", "high", "")
        case("finding needs evidence", False, "accepted empty")
    except ValueError as e:
        case("finding needs evidence", "evidence" in str(e), e)
    r1 = g6.add_finding("admin panel no auth", "high",
                        "GET /admin -> 200 with users table", "GET /admin", "200 12KB")
    case("finding accepted", r1 == "R1", r1)
    case("finding in digest", "R1" in g6.digest())

    # goals --------------------------------------------------------------
    g1 = g6.add_goal("get /challenge/flag.txt")
    sg = g6.add_goal("pass the login wall", parent=g1)
    g6.meet_goal(sg)
    g7 = FGS(p)
    case("sub-goal met, parent still open",
         g7.g["goals"][sg]["status"] == "met" and g7.g["goals"][g1]["status"] == "open")
    case("digest shows only open goals", "Goals open: 1" in g7.digest(), g7.digest()[:80])

    # dot export ---------------------------------------------------------
    dot = g7.to_dot()
    case("dot export has edges", "->" in dot and dot.startswith("digraph"), dot[:60])

    # stat ---------------------------------------------------------------
    s = g7.stat()
    case("stat counts", s["facts"] >= 60 and s["findings"] == 1 and s["goals_met"] == 1, s)

    # ---- Decide may only touch the graph (D1..D4)
    def raises(fn, needle):
        try:
            fn(); return False, "no exception"
        except ValueError as e:
            return (needle in str(e)), str(e)[:100]

    ok, d = raises(lambda: g7.decide({"ops": [{"op": "bash", "cmd": "id"}]}), "D1")
    case("D1 decide cannot run commands", ok, d)
    ok, d = raises(lambda: g7.decide({"ops": [{"op": "add_step", "intends": "x",
                                               "from": "F1", "shell": "id"}]}), "D2")
    case("D2 decide cannot smuggle extra keys", ok, d)
    ok, d = raises(lambda: g7.decide({"ops": []}), "D3")
    case("D3 empty decide refused", ok, d)
    applied = g7.decide({"ops": [{"op": "add_step", "intends": "probe /admin again",
                                  "from": "F1", "priority": 9}]})
    st = g7.decide_stats()
    case("D4 decide audited with digest", st["decide_runs"] == 1 and st["with_digest"] == 1, st)
    print("\n%d/%d fgs invariants holding" % (sum(1 for _, c in CASES if c), len(CASES)))
    return 0 if all(c for _, c in CASES) else 1


if __name__ == "__main__":
    sys.exit(main())
