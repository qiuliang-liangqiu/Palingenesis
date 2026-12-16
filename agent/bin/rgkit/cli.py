#!/usr/bin/env python3
"""rgkit.cli - one entry point for the non-rule parts of the toolkit."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import caps, envcheck, evidence, fgs, ops, retro, triage


def _solve_other(mode, target):
    """Bridge rgkit solve -> rgkit.solvers (bytes/JSON argument shapes)."""
    import rgkit.solvers as sv
    import json as _json
    import os as _os
    raw = open(target, "rb").read() if _os.path.exists(target) else str(target).encode()
    if mode == "enc":
        return sv.solve_enc(raw)
    if mode == "carve":
        return sv.solve_carve(raw, _os.path.join(_os.path.dirname(target) or ".", "carved"))
    if mode == "lsb":
        return sv.solve_lsb(target)
    if mode == "pcap":
        return sv.solve_pcap(target, _os.path.join(_os.path.dirname(target) or ".", "http_objs"))
    if mode == "prng":
        import re as _re
        nums = [int(x) for x in _re.findall(r"[-]?[0-9]+", raw.decode("latin1"))]
        return sv.solve_mt(nums) if len(nums) >= 624 else sv.solve_lcg(nums)
    if mode == "rsa":
        return sv.solve_rsa(**_json.loads(raw.decode()))
    if mode == "jwt":
        return sv.solve_jwt(raw.decode().strip())
    if mode == "xor":
        return sv.solve_xor(raw)
    if mode == "off":
        return sv.solve_offset(raw.decode().strip())
    return {"ok": False, "answer": None, "how": "unknown mode", "evidence": []}


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="rgkit",
        description="run-gate kit: triage / evidence / env / retro / doctor "
                    "(platform agnostic; rules live in bin/rulegate)")
    p.add_argument("--workdir", default=os.environ.get("RGKIT_WORKDIR", "."))
    sub = p.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("triage", help="fingerprint one target and classify A/B/C/D")
    q.add_argument("--addr", required=True)
    q.add_argument("--wait", type=int, default=0,
                   help="keep retrying until a port answers, up to N seconds")
    q.add_argument("--ports", default="")
    q.add_argument("--json", action="store_true")

    q = sub.add_parser("env", help="python libs / native tools / WSL / ssh / encoding")
    q.add_argument("--json", action="store_true")

    sv = sub.add_parser("solve", help="mechanical solvers (capability, not advice)")
    sv.add_argument("mode", choices=["elf", "oracle", "enc", "carve", "lsb", "pcap",
                                     "prng", "rsa", "jwt", "xor", "off"])
    sv.add_argument("target")
    sv.add_argument("--len", type=int, default=0)
    sv.add_argument("--max", type=int, default=3000)
    e = sub.add_parser("evidence", help="per-item dirs, candidates, ledger")
    es = e.add_subparsers(dest="e", required=True)
    q = es.add_parser("init"); q.add_argument("--items", default="")
    q = es.add_parser("add")
    q.add_argument("--item", required=True); q.add_argument("--flag", required=True)
    q.add_argument("--source", default=""); q.add_argument("--evidence", default="")
    q.add_argument("--confidence", default="medium")
    q = es.add_parser("log")
    q.add_argument("--item", required=True); q.add_argument("--flag", required=True)
    q.add_argument("--verdict", required=True,
                   choices=["correct", "duplicate", "wrong", "state_error"])
    q.add_argument("--evidence", default=""); q.add_argument("--state-before", default="")
    for f in ("calls", "input", "output", "cache-read", "cache-write", "reasoning"):
        q.add_argument("--" + f, type=int, default=0)
    q = es.add_parser("cost")
    q = es.add_parser("scan"); q.add_argument("--item", default="")
    q = es.add_parser("fresh"); q.add_argument("--max-age", type=int, default=1800)
    q = es.add_parser("show"); q.add_argument("--item", required=True)

    q = sub.add_parser("retro", help="write RETRO.md from the rulegate state")
    q.add_argument("--state", required=True); q.add_argument("--out", default="RETRO.md")

    q = sub.add_parser("fgs", help="Fact-Goal-Step graph (externalised world state)")
    q.add_argument("rest", nargs=argparse.REMAINDER,
                   help="fact|step|close|goal|meet|finding|digest|stat|show|dot")
    q.add_argument("--graph", default="", help="path to fgs.jsonl")

    q = sub.add_parser("caps", help="capability index (pull, not push)")
    q.add_argument("rest", nargs=argparse.REMAINDER,
                   help="index|suggest --text …|cost|check --text … --expect id")
    q = sub.add_parser("ops", help="domain-agnostic operators + local recipes")
    q.add_argument("rest", nargs=argparse.REMAINDER,
                   help="list|show O4|apply --text …|need disassemble|recipes")
    q = sub.add_parser("doctor", help="prove the toolkit works")
    q.add_argument("--state", default=""); q.add_argument("--items-dir", default="")

    a = p.parse_args(argv)
    w = a.workdir

    if a.cmd == "triage":
        ports = [int(x) for x in a.ports.split(",") if x.strip()]
        card = triage.run(a.addr, workdir=w, ports=ports, wait=a.wait,
                          quiet=a.json)
        if a.json:
            print(json.dumps(card, ensure_ascii=False, indent=1))
        return 0

    if a.cmd == "env":
        print(envcheck.run(a.json)); return 0

    if a.cmd == "evidence":
        if a.e == "init":
            print(evidence.init(w, a.items or None)); return 0
        if a.e == "add":
            print(evidence.add(w, a.item, a.flag, a.source, a.evidence, a.confidence)); return 0
        if a.e == "log":
            usage = {"calls": a.calls, "input": a.input, "output": a.output,
                     "cache_read": a.cache_read, "cache_write": a.cache_write,
                     "reasoning": a.reasoning}
            print(evidence.log(w, a.item, a.flag, a.verdict, a.evidence,
                               a.state_before, usage)); return 0
        if a.e == "cost":
            print(json.dumps(evidence.cost(w), ensure_ascii=False, indent=1)); return 0
        if a.e == "scan":
            rows = evidence.scan(w, a.item or None)
            for r in rows:
                print("%s %-42s %s" % ("USED " if r["already"] else "NEW  ",
                                       r["flag"], ",".join(r["where"])))
            print("%d flag-like strings (%d already used)"
                  % (len(rows), sum(1 for r in rows if r["already"])))
            return 0
        if a.e == "fresh":
            rows = evidence.fresh(w, a.max_age)
            for r in rows:
                print("%-12s age %ss (limit %ss)" % (r["item"], r["age_s"], a.max_age))
            print("%d stale candidate sets" % len(rows)); return 0
        if a.e == "show":
            print(json.dumps(evidence.show(w, a.item), ensure_ascii=False, indent=1)); return 0

    if a.cmd == "solve":
        if a.mode in ("elf", "oracle"):
            import rgkit.solve as _sv
            if a.mode == "elf":
                r = _sv.solve_elf(a.target)
            else:
                kw = {"max_requests": a.max}
                if a.len:
                    kw["length"] = a.len
                r = _sv.solve_oracle(a.target, **kw)
        else:
            r = _solve_other(a.mode, a.target)
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0 if r.get("ok") else 1

    if a.cmd == "fgs":
        # argparse.REMAINDER swallows sibling options, so --graph is extracted here
        rest, gp = list(a.rest), (a.graph or "")
        if "--graph" in rest:
            i = rest.index("--graph")
            gp = rest[i + 1] if i + 1 < len(rest) else ""
            del rest[i:i + 2]
        gp = gp or os.path.join(w, "fgs.jsonl")
        print(fgs.cli(rest, gp)); return 0

    if a.cmd == "caps":
        print(caps.cli(a.rest)); return 0

    if a.cmd == "ops":
        print(ops.cli(a.rest)); return 0

    if a.cmd == "retro":
        print(retro.retro(a.state, a.out)); return 0

    if a.cmd == "doctor":
        print(retro.doctor(a.state or None, a.items_dir or w)); return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
