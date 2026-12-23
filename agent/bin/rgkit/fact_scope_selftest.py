#!/usr/bin/env python3
"""Offline regression checks for structured observations / scoped facts / goal modes.

Runs with no network and no model calls. Verifies:
  1. orchestrator fact-append accepts a scoped Observation and stores it as observed.
  2. tbench extension keeps the Fact/Observation + achieve/cover contract and has
     no hard tail / negative-coverage / same-role blockers.
  3. system prompt documents Observation-vs-Fact and Goal modes.
  4. default execution mode restores direct main tools (Commander-only opt-in).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STAGE = ROOT if (ROOT / "extensions" / "tbench" / "index.ts").exists() else (ROOT / "dist" / "agent-image" / "stage")
ORCH = ROOT / "bin" / "orchestrator.py"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


def run_orch(env: dict, action: str, payload: dict) -> dict:
    p = subprocess.run(
        [sys.executable, str(ORCH), action],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
    )
    if p.returncode != 0:
        raise RuntimeError(p.stderr or p.stdout)
    return json.loads(p.stdout or "{}")


def main() -> int:
    td = Path(tempfile.mkdtemp(prefix="fact_scope_test_"))
    env = dict(os.environ)
    env["TBENCH_WORK_DIR"] = str(td)
    fact = {
        "id": "f-test-1",
        "kind": "observation",
        "claim_type": "negative_observation",
        "status": "observed",
        "method": "input_injection",
        "text": "403 on /admin as anonymous; other identities untested",
        "scope": {"identity": "anonymous", "path": "/admin", "condition_only": True},
        "evidence_ref": "HTTP 403 /admin",
        "boot_id": "boot-test",
    }
    r = run_orch(env, "fact-append", {"code": "a-01", "fact": fact})
    check("orchestrator accepts scoped observation", r.get("ok") is True, str(r))
    st = run_orch(env, "status", {})
    check("orchestrator counts the observation", st.get("facts") == 1, str(st))

    # Default fact-append status is observed, never auto-confirmed.
    r2 = run_orch(env, "fact-append", {"code": "a-01", "fact": {"kind": "observation", "text": "403"}})
    check("orchestrator second append ok", r2.get("ok") is True, str(r2))

    ts = (STAGE / "extensions" / "tbench" / "index.ts").read_text(encoding="utf-8")
    for needle in [
        "function factIsConfirmed",
        "negative_observation",
        "retry_with_untested_conditions",
        "goalMode",
        "goal_id",
        "Goal mode=cover",
        "within ~10 minutes",
    ]:
        check(f"tbench has {needle}", needle in ts)
    for banned in ["TAIL REFUSED", "NEGATIVE COVERAGE", "already has a running ${agent}"]:
        check(f"tbench removed hard gate {banned}", banned not in ts)

    sp = (STAGE / "TBENCH_SYSPROMPT.md").read_text(encoding="utf-8")
    for needle in ["Observation vs Fact", "Goal modes", "last 45 minutes", "unsolvable"]:
        check(f"sysprompt has {needle}", needle in sp)

    adapter = (STAGE / "app" / "tbench_adapter.py").read_text(encoding="utf-8")
    check("commander-only default off", 'env("TBENCH_COMMANDER_ONLY", "0")' in adapter)
    check("triage default off", 'env("TBENCH_TRIAGE", "0")' in adapter)

    print(f"{PASS}/{PASS} fact-scope checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
