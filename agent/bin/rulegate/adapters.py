#!/usr/bin/env python3
"""rulegate.adapters - the only platform-specific code.

An adapter answers five questions and nothing else:

    list_items()                    -> [ {id, label, done, got, total, status, addrs, tier} ]
    start(item_id)                  -> [addr, ...]
    close(item_id)                  -> bool
    submit(item_id, answer, ev)     -> {correct, awarded, correct_count, total_count, raw}
    capacity()                      -> int (how many targets may be live at once)

Everything else (pacing, stall, timeboxes, evidence gates, wording gates,
cleanroom, escalation, budgets, claims) lives in core.py and is platform
agnostic.

Built-in adapters
    static   - a JSON file with a list of items (any CTF / lab / manual list)
    tsecbench- the TSecBench platform via the run's tsec.py helper
    shell    - delegate to user-provided shell hooks (start/close/submit)
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys


class Base:
    name = "base"

    def list_items(self):
        raise NotImplementedError

    def start(self, item_id):
        raise NotImplementedError

    def close(self, item_id):
        return True

    def submit(self, item_id, answer, evidence=""):
        raise NotImplementedError

    def capacity(self):
        return 3

    def budget(self):
        """Optional: {'start': epoch, 'end': epoch} of the whole run."""
        return None


# --------------------------------------------------------------------- static
class StaticAdapter(Base):
    """Items come from a JSON file; no platform.

    {
      "capacity": 3,
      "budget": {"start": 1700000000, "end": 1700028800},
      "items": [
        {"id": "web-01", "label": "sql injection", "tier": "easy",
         "got": 0, "total": 1, "done": false, "addrs": ["10.0.0.1:80"]}
      ]
    }
    `submit` is not possible through this adapter unless "answers" maps
    id -> list of accepted answers (useful for offline drills / self-check).
    """
    name = "static"

    def __init__(self, path):
        self.path = path
        with open(path, encoding="utf-8") as f:
            self.data = json.load(f)

    def list_items(self):
        out = []
        for it in self.data.get("items", []):
            out.append({"id": it["id"], "label": it.get("label", ""),
                        "tier": it.get("tier", "default"),
                        "got": int(it.get("got", 0)), "total": int(it.get("total", 1)),
                        "done": bool(it.get("done", False)),
                        "status": it.get("status", "stopped"),
                        "addrs": it.get("addrs") or []})
        return out

    def start(self, item_id):
        for it in self.data.get("items", []):
            if it["id"] == item_id:
                return it.get("addrs") or []
        return []

    def submit(self, item_id, answer, evidence=""):
        table = self.data.get("answers") or {}
        accepted = table.get(item_id) or []
        correct = answer in accepted
        return {"correct": correct, "awarded": 1 if correct else 0,
                "correct_count": None, "total_count": None, "raw": {"local": True}}

    def capacity(self):
        return int(self.data.get("capacity", 3))

    def budget(self):
        return self.data.get("budget")


# ------------------------------------------------------------------- tsecbench
class TsecBenchAdapter(Base):
    """Thin wrapper over `<rundir>/tsec.py` (start/submit/listing)."""
    name = "tsecbench"

    def __init__(self, rundir):
        self.rundir = rundir
        sys.path.insert(0, rundir)
        import tsec  # noqa: PLC0415
        self.tsec = tsec

    def list_items(self):
        out = []
        for r in self.tsec.listing():
            out.append({"id": r["unique_code"], "label": r.get("description") or "",
                        "tier": r.get("difficulty") or "default",
                        "got": int(r.get("correct_flag_count") or 0),
                        "total": int(r.get("flag_count") or 0),
                        "done": bool(r.get("is_completed")),
                        "status": r.get("container_status"),
                        "addrs": r.get("container_addr") or []})
        return out

    def start(self, item_id):
        return self.tsec.start(item_id)

    def close(self, item_id):
        return bool((self.tsec.close(item_id) or {}).get("closed"))

    def submit(self, item_id, answer, evidence=""):
        try:
            r = self.tsec.submit(item_id, answer, evidence, force=True)
        except Exception as exc:  # noqa: BLE001
            # Local policy refusals are not platform failures: surface them as
            # rulegate Refused (handled by cli with [RG-REFUSE]) instead of error.
            if type(exc).__name__ == "SubmitRefused":
                from .core import Refused
                raise Refused(str(exc)) from None
            raise
        return {"correct": bool(r.get("correct")), "awarded": r.get("awarded") or 0,
                "correct_count": r.get("correct_flag_count"),
                "total_count": r.get("total_flag_count"), "raw": r}

    def capacity(self):
        cap = int(os.environ.get("RULEGATE_CAPACITY", "3") or 3)
        return cap


# ------------------------------------------------------------------------ shell
class ShellAdapter(Base):
    """Delegate to shell hooks so any harness can be plugged in without code.

    env:  RL_LIST, RL_START, RL_CLOSE, RL_SUBMIT, RL_CAPACITY
    Each hook receives the item id as $1 (submit also $2 = answer, $3 = evidence)
    and must print JSON on stdout.
    """
    name = "shell"

    def _run(self, key, *args):
        tpl = os.environ.get(key)
        if not tpl:
            return None
        cmd = tpl
        for i, a in enumerate(args, 1):
            cmd = cmd.replace("{$%d}" % i, shlex.quote(a))
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        if p.returncode != 0:
            raise RuntimeError("%s failed: %s" % (key, (p.stderr or p.stdout)[:300]))
        try:
            return json.loads(p.stdout)
        except Exception:
            return p.stdout.strip()

    def list_items(self):
        data = self._run("RL_LIST") or []
        out = []
        for it in data:
            out.append({"id": it["id"], "label": it.get("label", ""),
                        "tier": it.get("tier", "default"),
                        "got": int(it.get("got", 0)), "total": int(it.get("total", 1)),
                        "done": bool(it.get("done", False)),
                        "status": it.get("status", "unknown"),
                        "addrs": it.get("addrs") or []})
        return out

    def start(self, item_id):
        r = self._run("RL_START", item_id) or []
        return r if isinstance(r, list) else [str(r)]

    def close(self, item_id):
        return bool(self._run("RL_CLOSE", item_id))

    def submit(self, item_id, answer, evidence=""):
        r = self._run("RL_SUBMIT", item_id, answer, evidence) or {}
        return {"correct": bool(r.get("correct")), "awarded": r.get("awarded") or 0,
                "correct_count": r.get("correct_count"), "total_count": r.get("total_count"),
                "raw": r}

    def capacity(self):
        return int(os.environ.get("RL_CAPACITY", "3") or 3)


# ------------------------------------------------------------------------ none
class NullAdapter(Base):
    """For commands that do not touch items (report-check/guard/escalate/tick)."""
    name = "none"

    def list_items(self):
        return []

    def start(self, item_id):
        return []

    def submit(self, item_id, answer, evidence=""):
        raise RuntimeError("no adapter configured for submit (use --adapter ...)")

    def capacity(self):
        return int(os.environ.get("RULEGATE_CAPACITY", "3") or 3)


def build(name, **kw):
    if name == "static":
        return StaticAdapter(kw["path"])
    if name == "tsecbench":
        return TsecBenchAdapter(kw["rundir"])
    if name == "shell":
        return ShellAdapter()
    if name == "none":
        return NullAdapter()
    raise SystemExit("unknown adapter %r (none|static|tsecbench|shell)" % name)
