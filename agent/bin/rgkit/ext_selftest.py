"""Verify the run-gate extension itself (not the python gate).

Imports the real index.ts with a stubbed `pi`, then asserts:
  A  idle + unsolved + no open box      -> block (R23)
  A2 allowlisted command                -> pass
  B  open box present                   -> pass
  C  no run-current pointer             -> fail-open (pass)
  D  session_start                      -> writes logs/run-gate.status.json
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    p = subprocess.run(["node", "--experimental-strip-types",
                        os.path.join(HERE, "ext_harness.mjs")],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = (p.stdout or "").strip()
    try:
        r = json.loads(out[out.index("{"):])
    except Exception:
        print("harness failed:\n%s\n%s" % (out[:800], (p.stderr or "")[:800]))
        return 1
    checks = [
        ("loads without a global pi", r.get("E_no_module_scope_pi") is True),
        ("idle+unsolved+no box -> block", r.get("A_block") is True),
        ("allowlisted command passes", r.get("A2_allowlisted_passes") is True),
        ("open box passes", r.get("B_open_box_passes") is True),
        ("no pointer -> fail-open", r.get("C_no_pointer_failopen") is True),
        ("session_start writes status", isinstance(r.get("D_status_written"), dict)),
        ("0 items -> no pointer + BOOT-ERROR", r.get("F_autoboot_guarded") is True),
    ]
    ok = 0
    for name, good in checks:
        print("%-34s %s" % (name, "PASS" if good else "FAIL"))
        ok += 1 if good else 0
    print("\n%d/%d extension cases behaving" % (ok, len(checks)))
    return 0 if ok == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
