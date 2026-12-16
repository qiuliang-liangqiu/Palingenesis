"""Cleanroom enforcement test: does it block history *and* only history?

Runs the real extension twice:
  A) with a benchmark env present (must auto-arm, no manual export)
  B) with nothing set (must stay out of the way)
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HARNESS = os.path.join(HERE, "cleanroom_harness.mjs")
BLOCKED = ("old run dir", "archive dir", "teams notes", "jobs backup", "history tool", "bash old run")
ALLOWED = ("allowed: cwd", "allowed: generic skill")


def run(env_extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BENCHMARK", "TSEC_", "EVAL_CLEANROOM", "PI_CLEANROOM"))}
    env.update(env_extra)
    p = subprocess.run(["node", "--experimental-strip-types", HARNESS],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    try:
        return json.loads(p.stdout)
    except Exception:
        print("harness failed:\n%s\n%s" % (p.stdout[-800:], p.stderr[-800:]))
        return {}


def main() -> int:
    cases = []
    armed = run({"BENCHMARK_BASE_URL": "https://example.invalid"})
    for name in BLOCKED:
        cases.append(("armed blocks %-16s" % name.strip(), bool((armed.get(name) or {}).get("blocked"))))
    for name in ALLOWED:
        cases.append(("armed allows %-16s" % name.strip(), not (armed.get(name) or {}).get("blocked")))
    passive = run({})
    cases.append(("no env -> stays out of the way", not any((v or {}).get("blocked") for v in passive.values())))
    ok = 0
    for name, good in cases:
        print("%-38s %s" % (name, "PASS" if good else "FAIL"))
        ok += 1 if good else 0
    print("\n%d/%d cleanroom cases behaving" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
