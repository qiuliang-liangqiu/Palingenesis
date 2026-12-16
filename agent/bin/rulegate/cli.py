#!/usr/bin/env python3
"""rulegate.cli - argparse front-end; every subcommand maps 1:1 to a gate."""
from __future__ import annotations

import argparse
import sys

from . import adapters
from .core import Engine, Refused


def _engine(a):
    try:
        ad = adapters.build(a.adapter, path=a.items, rundir=a.rundir)
    except (SystemExit, Exception):  # no adapter needed for gate-only commands
        ad = adapters.NullAdapter()
    return Engine(ad, a.state, a.config, fgs_path=getattr(a, "fgs", "") or None)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="rulegate",
        description="platform-agnostic hard gates for scored runs "
                    "(anti-stop-early / anti-stall / anti-self-beautification).",
        epilog="rules: R1..R21, see bin/rulegate/README.md")
    p.add_argument("--state", default="rulegate_state.json")
    p.add_argument("--config", default=None)
    p.add_argument("--adapter", default="static",
                   choices=["none", "static", "tsecbench", "shell"])
    p.add_argument("--items", default=None, help="items json (adapter=static)")
    p.add_argument("--rundir", default=".", help="dir holding tsec.py (adapter=tsecbench)")
    p.add_argument("--fgs", default="", help="path to fgs.jsonl (Fact-Goal-Step graph)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def reg(name, fn, **kw):
        sp = sub.add_parser(name, **kw)
        sp.set_defaults(fn=fn)
        return sp

    reg("sync", lambda e, a: e.sync())
    reg("status", lambda e, a: e.status(a.json)).add_argument("--json", action="store_true")
    reg("tick", lambda e, a: e.tick())
    reg("idle-check", lambda e, a: e.idle_check())
    reg("next", lambda e, a: e.next_item())
    reg("triage-pass-done", lambda e, a: e.triage_pass_done())

    q = reg("open", lambda e, a: e.open(a.item, capacity=a.capacity,
                                        justify=a.justify, owner=a.owner))
    q.add_argument("item"); q.add_argument("--capacity", type=int)
    q.add_argument("--justify", default=""); q.add_argument("--owner", default="solo")

    q = reg("ready", lambda e, a: e.ready(a.item)); q.add_argument("item")
    q = reg("probe", lambda e, a: e.probe(a.item)); q.add_argument("item")

    q = reg("env-fail", lambda e, a: e.env_fail(a.item, a.evidence))
    q.add_argument("item"); q.add_argument("--evidence", required=True)

    q = reg("triage", lambda e, a: e.triage(a.item, a.category, a.note))
    q.add_argument("item"); q.add_argument("--category", required=True)
    q.add_argument("--note", default="")

    q = reg("work", lambda e, a: e.work(a.item, owner=a.owner, solo_ok=a.solo_ok,
                                        step=a.step))
    q.add_argument("item"); q.add_argument("--solo-ok", default="")
    q.add_argument("--step", default="", help="FGS step id this work executes")
    q.add_argument("--owner", default="solo")

    q = reg("beat", lambda e, a: e.beat(a.item, a.new))
    q.add_argument("item"); q.add_argument("--new", default="")

    q = reg("extend", lambda e, a: e.extend(a.item, a.new))
    q.add_argument("item"); q.add_argument("--new", required=True)

    q = reg("dispatch", lambda e, a: e.dispatch(a.item, a.worker))
    q.add_argument("item"); q.add_argument("--worker", default="lead")

    q = reg("rotate", lambda e, a: e.rotate(a.item, a.next, a.why,
                                            capacity=a.capacity, owner=a.owner))
    q.add_argument("item"); q.add_argument("--next", default="")
    q.add_argument("--why", default=""); q.add_argument("--capacity", type=int)
    q.add_argument("--owner", default="solo")

    q = reg("resume", lambda e, a: e.resume(a.item, capacity=a.capacity, owner=a.owner))
    q.add_argument("item"); q.add_argument("--capacity", type=int)
    q.add_argument("--owner", default="solo")

    q = reg("claim", lambda e, a: e.claim(a.item, a.owner, a.ttl))
    q.add_argument("item"); q.add_argument("--owner", required=True)
    q.add_argument("--ttl", type=int, default=900)
    q = reg("release", lambda e, a: e.release(a.item, a.owner))
    q.add_argument("item"); q.add_argument("--owner", required=True)

    q = reg("verdict", lambda e, a: e.verdict(
        a.item, a.unsolvable, a.note, checks={k: getattr(a, k) for k in
                                              ("constructive", "oracle", "algebra",
                                               "sidechannel", "parity")}))
    q.add_argument("item"); q.add_argument("--note", default="")
    q.add_argument("--unsolvable", action="store_true")
    for k in ("constructive", "oracle", "algebra", "sidechannel", "parity"):
        q.add_argument("--" + k, default="")

    q = reg("submit", lambda e, a: e.submit(a.item, a.answer, a.evidence,
                                            force=a.force, owner=a.owner))
    q.add_argument("item"); q.add_argument("answer")
    q.add_argument("--evidence", default=""); q.add_argument("--force", action="store_true")
    q.add_argument("--owner", default="solo")

    reg("finish-check", lambda e, a: e.finish_check())

    q = reg("escalate", lambda e, a: e.escalate(a.space, a.rate, a.budget_min,
                                                a.evidence, a.note))
    q.add_argument("--space", required=True); q.add_argument("--rate", required=True)
    q.add_argument("--budget-min", required=True)
    q.add_argument("--evidence", default=""); q.add_argument("--note", default="")

    q = reg("report-check", lambda e, a: e.report_check(a.path)); q.add_argument("path")
    q = reg("guard", lambda e, a: e.guard(a.command)); q.add_argument("command")

    a = p.parse_args(argv)
    try:
        out = a.fn(_engine(a), a)
        print("[RG-OK] " + str(out))
        return 0
    except Refused as r:
        print("[RG-REFUSE] " + r.msg)
        return 1


if __name__ == "__main__":
    sys.exit(main())
