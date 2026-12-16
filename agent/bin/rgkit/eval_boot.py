"""Bootstrap a fresh evaluation run so the new session inherits the gates.

What it guarantees (otherwise every gate we built is inert):
  1. a fresh rulegate state with `last_action = now`  (R23 does not instantly block)
  2. a pointer file  ~/.pi/agent/run-current  that extensions read, so no env var
  3. an EVAL-START.md inside the run dir: the exact commands, in order
  4. a preflight summary: adapter, capacity, item count, solver inventory

Usage:
    python bin/rgkit/eval_boot.py                       # next free run dir
    python bin/rgkit/eval_boot.py --dir run26a --adapter tsecbench
    python bin/rgkit/eval_boot.py --items items.json    # offline/static
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

AGENT = Path(__file__).resolve().parent.parent.parent
PY = sys.executable
CTL = AGENT / "bin" / "rulegate_ctl.py"
POINTER = AGENT / "run-current"
SOLVERS = ["elf", "oracle", "enc", "carve", "lsb", "pcap", "prng", "rsa", "jwt", "xor", "off"]


def next_dir() -> str:
    best = 0
    for p in AGENT.glob("run[0-9]*"):
        m = re.match(r"run(\d+)", p.name)
        if m:
            best = max(best, int(m.group(1)))
    return "run%d%s" % (best + 1, "b")


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", **kw)


def active_run_state() -> str:
    """Return the state path if a run is in progress (any open box), else ''."""
    try:
        ptr = POINTER
        if not ptr.exists():
            return ""
        st = Path(ptr.read_text(encoding="utf-8").strip())
        if not st.exists():
            return ""
        d = json.loads(st.read_text(encoding="utf-8"))
        open_boxes = [k for k, b in (d.get("boxes") or {}).items()
                      if b.get("status") == "open"]
        return ("%s (%d open boxes)" % (st, len(open_boxes))) if open_boxes else ""
    except Exception:
        return ""


def verify() -> int:
    """Is the enforcement actually live right now? PASS/FAIL, no hand-waving."""
    import time as _t
    checks = []
    ptr = POINTER
    state = None
    if ptr.exists():
        state = Path(ptr.read_text(encoding="utf-8").strip())
        checks.append(("run-current pointer", state.exists(), str(state)))
    else:
        checks.append(("run-current pointer", False, "missing -> R23 inert"))

    if state and state.exists():
        r = run([PY, str(CTL), "--state", str(state), "idle-check"])
        txt = (r.stdout or r.stderr or "").strip().splitlines()
        checks.append(("rulegate idle-check runs", r.returncode in (0, 1),
                       (txt[0][:80] if txt else "")))

    status = AGENT / "logs" / "run-gate.status.json"
    if status.exists():
        try:
            d = json.loads(status.read_text(encoding="utf-8"))
        except Exception:
            d = {}
        age = _t.time() - (d.get("ts", 0) / 1000.0)
        same = bool(d.get("state")) and state is not None and str(state) == str(d.get("state"))
        checks.append(("extension loaded (status file)", age < 900,
                       "age=%.0fs gate=%s" % (age, d.get("gate"))))
        checks.append(("extension sees this run's state", same,
                       "state=%s" % (d.get("state") or "null")))
    else:
        checks.append(("extension loaded (status file)", False,
                       "no logs/run-gate.status.json -> extension not loaded yet"))

    agents = AGENT / "AGENTS.md"
    has = agents.exists() and "eval_boot" in agents.read_text(encoding="utf-8", errors="replace")
    checks.append(("AGENTS.md boot section", has, str(agents)))

    bad = 0
    for name, good, note in checks:
        print("%-34s %-5s %s" % (name, "PASS" if good else "FAIL", note))
        bad += 0 if good else 1
    print(chr(10) + ("GATES LIVE" if bad == 0 else "NOT READY") + (" (%d/%d)" % (len(checks) - bad, len(checks))))
    return 0 if bad == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="")
    ap.add_argument("--adapter", default="", choices=["", "tsecbench", "static", "none"])
    ap.add_argument("--items", default="")
    ap.add_argument("--force", action="store_true", help="reuse an existing dir")
    ap.add_argument("--task", default="", help="benchmark task id -> stable run dir (idempotent)")
    ap.add_argument("--no-purge", action="store_true",
                    help="do not purge previous-run records before booting")
    ap.add_argument("--verify", action="store_true",
                    help="only check that the gates are live in THIS session")
    a = ap.parse_args()

    if a.verify:
        return verify()

    # 开局清场：把上一轮留下的脚本/notes/会话记录删掉，避免"工具复用"当能力。
    # 只在没有进行中的 run 时执行，避免误删本轮正在跑的东西。
    if not a.no_purge:
        active = active_run_state()
        if active:
            print("[boot] skip purge: run in progress (%s)" % active)
        else:
            pg = AGENT / "bin" / "purge_old_records.py"
            if pg.exists():
                pr = run([PY, str(pg), "--cutoff", "now", "--apply"])
                tail = [l for l in (pr.stdout or "").splitlines() if l.startswith("deleted")
                        or l.startswith("manifest")]
                print("[boot] purge: " + ("; ".join(tail) if tail else "nothing to delete"))

    if a.task:
        # stable per-task dir so an auto-bootstrap on every session is idempotent
        tag = re.sub(r"[^0-9A-Za-z]+", "", a.task)[-8:] or "task"
        a.dir = a.dir or ("run_t" + tag)
        a.force = True
    name = a.dir or next_dir()
    rundir = AGENT / name
    if rundir.exists() and not a.force:
        print("[boot] %s exists; use --force to reuse" % rundir, file=sys.stderr)
        return 2
    rundir.mkdir(parents=True, exist_ok=True)
    state = rundir / "rg_state.json"

    adapter = a.adapter
    if not adapter:
        adapter = "static" if a.items else ("tsecbench" if os.environ.get("BENCHMARK_TOKEN")
                                            or os.environ.get("TSEC_TOKEN") else "none")
    cmd = [PY, str(CTL), "--state", str(state), "--adapter", adapter]
    if a.items:
        cmd += ["--items", a.items]
    r = run(cmd + ["sync"])
    if r.returncode != 0 or "RG-REFUSE" in (r.stdout or ""):
        # No live platform (dry run): write an empty but schema-valid state.
        # During a real run the tsecbench adapter syncs the real item list.
        now = time.time()
        state.write_text(json.dumps({
            "run_start": now, "tick": now, "last_action": now,
            "items": {}, "boxes": {}, "verdicts": {}, "ledger": [],
            "escalations": [], "claims": {}, "triage_complete": False,
            "adapter": adapter,
        }, ensure_ascii=False, indent=1), encoding="utf-8")
        print("[boot] adapter %r unavailable -> wrote empty state (dry-run mode)" % adapter)
        err = rundir / "BOOT-ERROR.txt"
        err.write_text(
            "adapter %r returned no items. " % adapter + chr(10) +
            "If this is a real evaluation, the harness token/base URL are missing " + chr(10) +
            "from this process (env.sh exports do not reach an already-running pi)." + chr(10) +
            "R23 will stay inert and worker dispatch has no item list." + chr(10),
            encoding="utf-8")
        print("[boot] WARNING: wrote %s -- gates will be inert this session" % err)

    try:
        _items = len(json.loads(state.read_text(encoding="utf-8")).get("items") or {})
    except Exception:  # noqa: BLE001
        _items = 0
    if _items == 0:
        print("[boot] state has 0 items -> NOT writing run-current "
              "(R23 stays inert instead of pretending to be armed)")
    else:
        POINTER.write_text(str(state), encoding="utf-8")

    cap = run([PY, str(AGENT / "bin" / "team_pool.py"), "capacity"])
    cap_txt = (cap.stdout or "").strip().splitlines()[-1] if cap.stdout else "{}"

    start = rundir / "EVAL-START.md"
    start.write_text("\n".join([
        "# 本轮开局（自动生成 %s）" % time.strftime("%Y-%m-%d %H:%M"),
        "",
        "- rulegate state: `%s`" % state,
        "- pointer: `%s` -> 上面的路径（扩展自动读取，不需要 env）" % POINTER,
        "- capacity: `%s`" % cap_txt,
        "",
        "## 开局四条命令（按顺序）",
        "",
        "```bash",
        "python bin/rgkit.py doctor --state %s" % state,
        "python bin/rulegate_ctl.py --state %s sync" % state,
        "python bin/team_pool.py capacity",
        "python bin/team_pool.py clock",
        "```",
        "",
        "## 每箱的循环（短尝试 × 多次）",
        "",
        "```bash",
        "python bin/rulegate_ctl.py --state %s open <code>" % state,
        "python -m framework.cli run <code> --no-probe     # 取 addr，不要让它自动关箱",
        "python bin/team_pool.py pulse <code> --dry",
        "python bin/team_pool.py pulse <code>              # 3 条短尝试，各 <=300s/40 调用",
        "python bin/team_pool.py poll 30",
        "```",
        "",
        "## 提交纪律（唯一入口）",
        "",
        "```bash",
        "python work/sub.py <code> <flag> --evidence \"<怎么来的>\"   # TSecBench",
        "```",
        "",
        "## 能力层（先跑工具，再谈思路）",
        "",
        "`rgkit solve {%s}`" % ",".join(SOLVERS),
        "",
        "## 本轮要比的三个数（对比 run25a）",
        "",
        "| 指标 | run25a（旧） | 目标 |",
        "|---|---|---|",
        "| 每箱尝试数 | 5.0（314 job / 63 箱） | ≥ 20 |",
        "| error 中 unreachable 占比 | 59.6%（34/57） | ≤ 25% |",
        "| first-try 占比（模型） vs rescued（协议） | 98.9% / 1.1% | 保持正确率，提升 flags |",
        "| 无开箱空闲 >30min | 6.5 小时 | 0 次（R23 会拦） |",
        "",
        "复盘时必须跑：`python bin/rgkit.py retro --state %s` 与" % state,
        "`python bin/team_pool.py cost all` / `python bin/team_pool.py errors`。",
        "",
    ]), encoding="utf-8")

    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory"],
                             capture_output=True, text=True, timeout=15).stdout.strip()
        free_mb = int(int(out) / 1024)
    except Exception:  # noqa: BLE001
        free_mb = 99999
    if free_mb < 2000:
        print("[boot] WARNING: only %dMB free. Each pi worker needs ~300-500MB; "
              "node aborts (V8 Realloc) happen below ~800MB. Closing a VM/browser "
              "is worth more than any config change here." % free_mb)
    print("[boot] run dir : %s" % rundir)
    print("[boot] state   : %s" % state)
    print("[boot] pointer : %s" % POINTER)
    print("[boot] adapter : %s | capacity %s" % (adapter, cap_txt))
    print("[boot] start   : %s" % start)
    print("[boot] solvers : %s" % ",".join(SOLVERS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
