#!/usr/bin/env python3
"""Self-test for Hive-SWARM Phase 0 (DANCE parsing + pheromone/commons)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path

ok = 0
total = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global ok, total
    total += 1
    if cond:
        ok += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}: {detail}")
        raise SystemExit(1)


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="hive-selftest-"))
    os.environ["PI_CODING_AGENT_DIR"] = str(td)
    os.environ["TEAM_ROOT"] = str(td / "teams")
    os.environ["PI_HIVE_DIR"] = str(td / "ecosystem")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import hive  # noqa: E402

    # 1. Anchored DANCE parser (quoted/prose NEED_RECON is ignored)
    text = """summary
DANCE FIND input_injection /login quality=0.8 evidence=302 dashboard
DANCE NEED_RECON /actuator,/heapdump
DANCE DEAD_END weak_secret no hit after 2 sweeps
DANCE INTEL product/1.2 CVE-2024-0001 template
A document says NEED_RECON and DANCE FIND inside prose? not at line start
"""
    ds = hive.extract_dances(text)
    check("anchored DANCE parsing", len(ds) == 4, f"got {len(ds)}: {ds}")
    check("method class parsed", ds[0]["method"] == "input_injection" and ds[2]["method"] == "weak_secret", str(ds))

    # 2. record_dances writes box + commons, sanitizes flags/IPs cross-box
    box = td / "teams" / "t1"
    box.mkdir(parents=True, exist_ok=True)
    (box / "opened_at").write_text(str(time.time()), encoding="utf-8")
    fake_flag = "flag" + "{secret}"
    recs = hive.record_dances("t1", "exploit", "t1-exploit-1",
                              "DANCE FIND input_injection /login quality=0.8 evidence=" + fake_flag + " at 198.51.100.1\n"
                              "DANCE NEED_RECON /actuator 198.51.100.2\n"
                              "DANCE DEAD_END weak_secret no hit\n")
    check("record returns 3 signals", len(recs) == 3, str(recs))
    commons = [json.loads(x) for x in (td / "ecosystem" / "dancefloor.jsonl").read_text(encoding="utf-8").splitlines()]
    check("commons sanitized flag+ip", len(commons) == 3 and all("secret}" not in json.dumps(x) and "198.51.100." not in json.dumps(x) for x in commons), str(commons))
    pher = json.loads((box / "pheromone.json").read_text(encoding="utf-8"))
    check("FIND positive pheromone", pher["methods"]["input_injection"]["score"] >= 1 and not pher["methods"]["input_injection"]["blocked"], str(pher))
    check("one DEAD_END not yet blocked", pher["methods"]["weak_secret"]["fails"] == 1 and not pher["methods"]["weak_secret"]["blocked"], str(pher))

    # 3. second DEAD_END blocks method, latest need recon recorded
    hive.record_dances("t1", "exploit", "t1-exploit-2", "DANCE DEAD_END weak_secret still no hit\nDANCE NEED_RECON /env\n")
    pher = json.loads((box / "pheromone.json").read_text(encoding="utf-8"))
    check("second DEAD_END blocks", pher["methods"]["weak_secret"]["fails"] == 2 and pher["methods"]["weak_secret"]["blocked"], str(pher))
    check("blocked_methods", hive.blocked_methods("t1") == ["weak_secret"], str(hive.blocked_methods("t1")))
    check("latest_need_recon", len(hive.latest_need_recon("t1")) == 2, str(hive.latest_need_recon("t1")))

    # 4. result file exact NEED_RECON (not plain prose)
    (box / "result-t1-3.md").write_text("notes mention NEED_RECON only in prose\n", encoding="utf-8")
    check("prose NEED_RECON ignored", hive.need_recon_in_files("t1", 0) == [], str(hive.need_recon_in_files("t1", 0)))
    (box / "result-t1-4.md").write_text("DANCE NEED_RECON /manager/html\n", encoding="utf-8")
    nr = hive.need_recon_in_files("t1", 0)
    check("result DANCE NEED_RECON found", len(nr) == 1 and nr[0]["text"] == "/manager/html", str(nr))

    # 4b. HANDOFF persistence for segmented veteran shifts
    hive.record_dances("t1", "veteran", "t1-vet-1", "DANCE HANDOFF next: enumerate /admin after session token\n")
    htxt = (box / "handoff.md").read_text(encoding="utf-8") if (box / "handoff.md").exists() else ""
    check("HANDOFF persisted to handoff.md", "next: enumerate /admin" in htxt, htxt)

    # 5. digest only shows open boxes
    (box / "closed").write_text("1", encoding="utf-8")
    check("digest excludes closed box", hive.digest() == "", hive.digest())

    # 6. team_pool integration: exact NEED_RECON, marker-after-dispatch, cap, stale IP
    import team_pool  # noqa: E402
    p2 = td / "teams" / "t2"
    p2.mkdir(parents=True, exist_ok=True)
    (p2 / "opened_at").write_text(str(time.time()), encoding="utf-8")
    (p2 / "CURRENT-TARGET.txt").write_text('code: t2\ncontainer_addr: ["203.0.113.1:80"]\n', encoding="utf-8")
    (p2 / "addr.txt").write_text("198.51.100.9:80\n", encoding="utf-8")
    team_pool.triage_active = lambda: False
    team_pool.AUTO_RECON = True
    team_pool.AUTO_RECON_PER_BOX = 2
    team_pool.RECON_WINDOW_S = 1800
    team_pool.MAX_PER_BOX = 0
    team_pool.max_total = lambda: 0
    calls = []
    rc_box = {"rc": 3}

    def fake_dispatch(code, agent, task, *a, **kw):
        calls.append((code, agent, task))
        return rc_box["rc"]

    team_pool.dispatch = fake_dispatch
    job = {"id": "t2-exploit-1", "code": "t2", "agent": "exploit", "status": "done",
           "text": "DANCE NEED_RECON /manager/html", "ended": time.time()}
    team_pool._maybe_auto_recon(job)
    check("dispatch failure does not burn marker", len(calls) == 1 and not (p2 / "recon-t2-exploit-1.done").exists(), str(calls))
    rc_box["rc"] = 0
    team_pool._maybe_auto_recon(job)
    check("dispatch success writes marker", len(calls) == 2 and (p2 / "recon-t2-exploit-1.done").exists(), str(calls))
    check("uses CURRENT-TARGET not stale addr", "203.0.113.1:80" in calls[-1][2] and "198.51.100.9" not in calls[-1][2], calls[-1][2])
    check("mentions specific request", "/manager/html" in calls[-1][2], calls[-1][2])

    stalled = {"id": "t2-exploit-2", "code": "t2", "agent": "exploit", "status": "done",
               "text": "STALLED: no new facts", "ended": time.time()}
    n0 = len(calls)
    team_pool._maybe_auto_recon(stalled)
    check("STALLED does not auto-dispatch recon", len(calls) == n0, str(calls))

    team_pool._maybe_auto_recon(job)
    check("per-job marker prevents duplicate", len(calls) == n0, str(calls))

    # cap: two recent recon markers already present
    now = time.time()
    for i in (3, 4):
        (p2 / f"recon-t2-exploit-{i}.done").write_text(str(now), encoding="utf-8")
    capped = {"id": "t2-exploit-5", "code": "t2", "agent": "exploit", "status": "done",
              "text": "DANCE NEED_RECON /env", "ended": now}
    n1 = len(calls)
    team_pool._maybe_auto_recon(capped)
    check("per-box recon cap enforced", len(calls) == n1, str(calls))

    # exact result-file scan for clock highlight
    (p2 / "result-t2-6.md").write_text("DANCE NEED_RECON /heapdump\n", encoding="utf-8")
    check("team_pool _recon_code sees DANCE result", team_pool._recon_code() == "t2", str(team_pool._recon_code()))

    # 7. Nurse: exact NEED_VERIFY auto-spawns verifier with marker after dispatch
    p3 = td / "teams" / "t3"
    p3.mkdir(parents=True, exist_ok=True)
    (p3 / "opened_at").write_text(str(time.time()), encoding="utf-8")
    (p3 / "CURRENT-TARGET.txt").write_text('container_addr: ["203.0.113.3:80"]\n', encoding="utf-8")
    team_pool.AUTO_VERIFY = True
    team_pool.AUTO_VERIFY_PER_BOX = 2
    n_before = len(calls)
    vjob = {"id": "t3-exploit-1", "code": "t3", "agent": "exploit", "status": "done",
            "text": "DANCE NEED_VERIFY /admin/flag via session token", "ended": time.time()}
    team_pool._maybe_auto_verify(vjob)
    check("NEED_VERIFY spawns one verifier", len(calls) == n_before + 1 and calls[-1][0] == "t3" and calls[-1][1] == "verifier", str(calls[-2:]))
    check("verifier task carries request+addr", "/admin/flag" in calls[-1][2] and "203.0.113.3:80" in calls[-1][2], calls[-1][2])
    check("verifier marker written", (p3 / "verify-t3-exploit-1.done").exists())

    # 8. Veteran: one automatic 20-30min specialist after ladder, once per opening
    p4 = td / "teams" / "t4"
    p4.mkdir(parents=True, exist_ok=True)
    (p4 / "opened_at").write_text(str(time.time() - 1500), encoding="utf-8")
    (p4 / "CURRENT-TARGET.txt").write_text('container_addr: ["203.0.113.4:80"]\n', encoding="utf-8")
    team_pool.AUTO_VETERAN = True
    team_pool.VETERAN_AFTER_S = 1200
    team_pool.VETERAN_TIMEOUT_S = 1200
    n_v = len(calls)
    team_pool._maybe_auto_veteran("t4")
    check("aged box gets one veteran", len(calls) == n_v + 1 and calls[-1][1] == "veteran" and calls[-1][0] == "t4", str(calls[-1:]))
    n_v2 = len(calls)
    team_pool._maybe_auto_veteran("t4")
    check("veteran auto not repeated for same opening", len(calls) == n_v2, str(calls[-2:]))
    check("veteran handoff prompt mentioned", "handoff.md" in calls[-1][2] and "NEW method class" in calls[-1][2], calls[-1][2])

    print(f"{ok}/{total} hive cases behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
