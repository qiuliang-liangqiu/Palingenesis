#!/usr/bin/env python3
"""Run a local compute command under scoped memory/time limits.

Intended for ad-hoc Python search scripts (DFS/brute-force/permutations) run by
the agent inside the shared benchmark container.  It does NOT impose any global
container limit and is not needed for normal tools such as nuclei, z3, gcc or
web scans.

Usage:
  python3 /opt/agent/bin/mech/limited_run.py --mem-mb 2048 --timeout 300 -- \
      python3 /tmp/search.py

Exit codes:
  124  wall-clock timeout (process group terminated)
  137  child killed by SIGKILL (often OOM / RLIMIT_AS / OOM killer)
  otherwise the child's exit code
"""
from __future__ import annotations

import argparse
import os
import resource
import signal
import subprocess
import sys
import time


def _child_setup(mem_bytes: int, cpu_seconds: int | None):
    def setup() -> None:
        try:
            os.setsid()
        except Exception:
            pass
        if mem_bytes > 0:
            try:
                # Cap address space for this child only.  Setting the hard limit
                # equal to the soft limit guarantees the child cannot raise it.
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except Exception:
                pass
        if cpu_seconds and cpu_seconds > 0:
            try:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
            except Exception:
                pass
        # Best effort: make this ad-hoc search process the preferred OOM victim
        # instead of the agent/other workers if memory pressure still happens.
        try:
            with open("/proc/self/oom_score_adj", "w", encoding="utf-8") as fh:
                fh.write("500")
        except Exception:
            pass

    return setup


def _kill_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(proc.pid, sig)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_limited(cmd: list[str], mem_mb: int, timeout: float, cpu_seconds: int | None) -> int:
    mem_bytes = max(0, int(mem_mb)) * 1024 * 1024
    t0 = time.time()
    try:
        proc = subprocess.Popen(
            cmd,
            preexec_fn=_child_setup(mem_bytes, cpu_seconds),
            start_new_session=False,
        )
    except FileNotFoundError:
        print(f"[limited_run] command not found: {cmd[0]}", file=sys.stderr)
        return 127
    except Exception as exc:
        print(f"[limited_run] spawn failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 126
    try:
        rc = proc.wait(timeout=timeout if timeout and timeout > 0 else None)
    except subprocess.TimeoutExpired:
        elapsed = time.time() - t0
        print(
            f"[limited_run] timeout after {timeout:.1f}s (elapsed={elapsed:.1f}s, mem_mb={mem_mb or 'unlimited'}) "
            "-> terminating child",
            file=sys.stderr,
        )
        _kill_group(proc, signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            _kill_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
        return 124
    if rc < 0:
        sig = -rc
        if sig == signal.SIGKILL:
            print(
                f"[limited_run] child killed by SIGKILL (mem_mb={mem_mb or 'unlimited'}, "
                f"timeout={timeout or 'off'}); reduce the search space or raise --mem-mb",
                file=sys.stderr,
            )
            return 137
        return 128 + sig
    return rc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run a local command with scoped memory/time limits.")
    ap.add_argument("--mem-mb", type=int, default=2048, help="address-space cap in MiB (0 = no cap; default 2048)")
    ap.add_argument("--timeout", type=float, default=300.0, help="wall-clock timeout in seconds (0 = off; default 300)")
    ap.add_argument("--cpu", type=int, default=0, help="optional CPU-seconds cap (0 = off)")
    ap.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command [args...]")
    a = ap.parse_args(argv)
    cmd = list(a.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        ap.error("missing command after --")
    return run_limited(cmd, a.mem_mb, a.timeout, a.cpu if a.cpu > 0 else None)


if __name__ == "__main__":
    raise SystemExit(main())
