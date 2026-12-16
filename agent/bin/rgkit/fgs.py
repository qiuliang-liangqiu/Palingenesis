#!/usr/bin/env python3
"""rgkit.fgs - Fact-Goal-Step graph: the externalised world state (Cairn style).

Why this exists
    rulegate 管的是"过程纪律"（不早停 / 不空转 / 不带病结论）；它不知道
    "这个世界现在确定成什么样了"。线性 notes.md 与 `beat --new` 只能记事，
    不能回答三件决定下一步的事：
        1. 哪些 Fact 还没有任何 Step 去用它？  -> 目标空间还没展开
        2. 哪个 Step 卡在 testing 太久？        -> 该弃/该拆（对应 R4）
        3. 哪个 Goal 已经由既有 Fact 满足？      -> 可以收
    这三个问题只有图能答。所以这里做一张 **只追加** 的图（append-only log，
    状态是投影），三条边就是因果：Fact --(Step)--> 新 Fact。

术语（与 Cairn 对齐）
    Fact   已确认的世界状态（必须带 evidence；无证据的是猜测，不是 Fact）
    Step   一次可执行动作：`from` 事实 -> 预期产出（新 fact / finding）
    Goal   完成条件；可挂子目标（Sub-Goal），可 abandoned（=排期放弃，不是"题坏"）
    Finding 搜索产物（漏洞/线索）。CTF 里 Goal==Flag；渗透/审计里产物是 Finding

三个不变量（代码强制）
    I1  Fact 必须有 evidence（>=8 字符），否则拒绝写入
    I2  Step 必须 `from` 至少一个已存在的 Fact（否则是空想，不是搜索）
    I3  Digest 有上限（facts<=40, steps<=12, findings<=10），保证 Decide 的
        上下文是 O(1) 而不是 O(历史)，这才能"每次从干净上下文重新决断"

Commands（`python bin/rgkit.py fgs …`）
    fact   --text … --evidence … [--source …] [--confidence high|medium|low] [--tag …]
    step   --intends … --from F1,F2 [--tool …] [--priority N] [--goal G1]
    close  --id S1 --status done|discarded [--new-fact F2] [--finding R1]
    goal   --text … [--parent G1]          meet --id G1
    finding --title … --severity … --evidence … [--request …] [--response …]
    digest [--max-facts 40] [--max-steps 12]     # <- 这就是 Decide 的输入
    stat                                         # 孤儿 Fact / 卡住的 Step / 未满足 Goal
    show [--json]                                # 全图
"""
from __future__ import annotations

import json
import os
import re
import time

KINDS = ("fact", "step", "close", "goal", "meet", "finding")
SEV = ("info", "low", "medium", "high", "critical")


def _now():
    return time.time()


def _ts(t=None):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t if t is not None else _now()))


class FGS:
    def __init__(self, path):
        self.path = path
        self.events = []
        self.g = {"facts": {}, "steps": {}, "goals": {}, "findings": {}, "seq": {}}
        self._load()

    # ------------------------------------------------------------- storage
    def _load(self):
        if not os.path.exists(self.path):
            return
        with open(self.path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                self.events.append(ev)
                self._apply(ev)

    def _next(self, prefix):
        n = self.g["seq"].get(prefix, 0) + 1
        self.g["seq"][prefix] = n
        return "%s%d" % (prefix, n)

    def append(self, ev):
        ev.setdefault("t", _now())
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        self.events.append(ev)
        self._apply(ev)

    def _bump(self, node_id):
        """IDs must be durable across processes: derive the counter from the log."""
        m = re.match(r"^([A-Z])(\d+)$", str(node_id or ""))
        if m:
            pre, n = m.group(1), int(m.group(2))
            self.g["seq"][pre] = max(self.g["seq"].get(pre, 0), n)

    def _apply(self, ev):
        k = ev.get("kind")
        if k in ("fact", "step", "goal", "finding"):
            self._bump(ev.get("id"))
        if k == "fact":
            self.g["facts"][ev["id"]] = ev
        elif k == "step":
            self.g["steps"][ev["id"]] = ev
        elif k == "close":
            s = self.g["steps"].get(ev["id"])
            if s:
                s["status"] = ev["status"]
                s["closed_at"] = ev.get("t")
                s["new_facts"] = ev.get("new_facts") or []
                s["finding"] = ev.get("finding")
        elif k == "goal":
            self.g["goals"][ev["id"]] = ev
        elif k == "meet":
            if ev["id"] in self.g["goals"]:
                self.g["goals"][ev["id"]]["status"] = ev.get("status", "met")
        elif k == "finding":
            self.g["findings"][ev["id"]] = ev
        elif k == "step_repr":
            s2 = self.g["steps"].get(ev.get("id"))
            if s2:
                s2["priority"] = int(ev.get("priority", s2.get("priority", 5)))

    # ---------------------------------------------------------------- rules
    def add_fact(self, text, evidence, source="", confidence="medium", tags=None):
        if len((evidence or "").strip()) < 8:
            raise ValueError("I1: a Fact needs evidence (>=8 chars). "
                             "An unverified guess is not a fact - put it in a Step.")
        fid = self._next("F")
        self.append({"kind": "fact", "id": fid, "text": text.strip()[:400],
                     "evidence": evidence.strip()[:400], "source": source[:200],
                     "confidence": confidence, "tags": tags or []})
        return fid

    def add_step(self, intends, frm, tool="", priority=5, goal=""):
        frm = [f for f in (frm or []) if f]
        missing = [f for f in frm if f not in self.g["facts"]]
        if missing:
            raise ValueError("I2: Step references unknown facts %s" % missing)
        if not frm:
            raise ValueError("I2: a Step must be derived from >=1 existing Fact "
                             "(otherwise it is a wish, not a search move)")
        sid = self._next("S")
        self.append({"kind": "step", "id": sid, "intends": intends.strip()[:300],
                     "from": frm, "tool": tool, "priority": int(priority),
                     "goal": goal, "status": "pending"})
        return sid

    def close_step(self, sid, status, new_facts=None, finding=None):
        if sid not in self.g["steps"]:
            raise ValueError("unknown step %s" % sid)
        if status not in ("done", "discarded", "testing"):
            raise ValueError("status must be done|discarded|testing")
        self.append({"kind": "close", "id": sid, "status": status,
                     "new_facts": new_facts or [], "finding": finding})

    def add_goal(self, text, parent=""):
        gid = self._next("G")
        self.append({"kind": "goal", "id": gid, "text": text.strip()[:300],
                     "parent": parent, "status": "open"})
        return gid

    def meet_goal(self, gid, status="met"):
        if gid not in self.g["goals"]:
            raise ValueError("unknown goal %s" % gid)
        self.append({"kind": "meet", "id": gid, "status": status})

    def add_finding(self, title, severity="medium", evidence="", request="", response=""):
        if severity not in SEV:
            raise ValueError("severity must be one of %s" % (SEV,))
        if len((evidence or "").strip()) < 8:
            raise ValueError("a Finding needs evidence (>=8 chars)")
        rid = self._next("R")
        self.append({"kind": "finding", "id": rid, "title": title.strip()[:200],
                     "severity": severity, "evidence": evidence.strip()[:400],
                     "request": request[:400], "response": response[:400]})
        return rid

    # -------------------------------------------------------------- reading
    def open_goals(self):
        return [g for g in self.g["goals"].values() if g.get("status") == "open"]

    def pending_steps(self):
        st = [s for s in self.g["steps"].values() if s.get("status") in ("pending", "testing")]
        return sorted(st, key=lambda s: (-int(s.get("priority") or 0), s.get("t") or 0))

    def orphan_facts(self):
        """Facts no Step consumes and no Step produced (i.e. dead ends)."""
        used = set()
        produced = set()
        for s in self.g["steps"].values():
            used.update(s.get("from") or [])
            produced.update(s.get("new_facts") or [])
        return [f for fid, f in self.g["facts"].items()
                if fid not in used and fid not in produced]

    def stale_steps(self, limit_s=900):
        """A Step left in testing *or* never picked up, older than limit_s."""
        now = _now()
        out = []
        for s in self.g["steps"].values():
            if s.get("status") in ("testing", "pending") and now - (s.get("t") or now) > limit_s:
                out.append((s, int(now - s["t"])))
        return sorted(out, key=lambda x: -x[1])

    def digest(self, max_facts=40, max_steps=12, max_findings=10, stale_s=900):
        """Bounded snapshot for a *fresh* Decide context (I3)."""
        facts = list(self.g["facts"].values())
        conf = {"high": 0, "medium": 1, "low": 2}
        facts.sort(key=lambda f: (conf.get(f.get("confidence"), 1), -(f.get("t") or 0)))
        goals = self.open_goals()
        steps = self.pending_steps()[:max_steps]
        finds = sorted(self.g["findings"].values(),
                       key=lambda r: -SEV.index(r.get("severity", "low")))[:max_findings]
        lines = ["# Decide digest  (%s)" % _ts(),
                 "## Goals open: %d" % len(goals)]
        for g in goals:
            lines.append("  %s %s%s" % (g["id"], g["text"],
                                        ("  [sub of %s]" % g["parent"]) if g.get("parent") else ""))
        lines.append("## Facts: %d (showing %d)" % (len(facts), min(len(facts), max_facts)))
        for f in facts[:max_facts]:
            lines.append("  %s [%s] %s  <- %s" % (f["id"], f.get("confidence", "?"),
                                                  f["text"], f.get("evidence", "")[:70]))
        lines.append("## Steps pending: %d (showing %d, by priority)" % (
            len(self.pending_steps()), len(steps)))
        for s in steps:
            lines.append("  %s p%s [%s] %s  from %s%s" % (
                s["id"], s.get("priority"), s.get("status"), s["intends"],
                ",".join(s.get("from") or []),
                ("  goal %s" % s["goal"]) if s.get("goal") else ""))
        lines.append("## Findings: %d" % len(self.g["findings"]))
        for r in finds:
            lines.append("  %s [%s] %s" % (r["id"], r["severity"], r["title"]))
        st = self.stale_steps(stale_s)
        if st:
            lines.append("## STALE steps (>%dmin untouched): %d" % (stale_s // 60, len(st)))
            for s, age in st:
                lines.append("  %s [%s] %s  (%d min) -> run it, split it, or close --status discarded"
                             % (s["id"], s.get("status"), s["intends"][:60], age // 60))
        orph = self.orphan_facts()
        if orph:
            lines.append("## ORPHAN facts (no step uses or produced them): %d" % len(orph))
            for f in orph[:6]:
                lines.append("  %s %s" % (f["id"], f["text"][:70]))
        lines.append("## Decide now: for each pending Step decide add/discard/reprioritise; "
                     "turn orphan facts into Steps; split stale Steps.")
        return "\n".join(lines)

    # ------------------------------------------------------------ Decide
    DECIDE_OPS = ("add_step", "close_step", "set_priority", "add_goal",
                  "meet_goal", "add_fact", "add_finding")
    DECIDE_ALLOWED_KEYS = {
        "add_fact": {"op", "text", "evidence", "source", "confidence", "tag"},
        "add_step": {"op", "intends", "from", "tool", "priority", "goal"},
        "close_step": {"op", "id", "status", "new_fact", "finding"},
        "set_priority": {"op", "id", "priority"},
        "add_goal": {"op", "text", "parent"},
        "meet_goal": {"op", "id", "status"},
        "add_finding": {"op", "title", "severity", "evidence", "request", "response"},
    }

    def decide(self, diff, digest_sha=None):
        """Apply a Decide proposal. Decide may ONLY touch the graph (Cairn).

        Structural guarantees:
          D1 every op is a graph op (no shell/http/file keys anywhere)
          D2 unknown keys in a proposal are refused (cannot smuggle a command)
          D3 a Decide that changes nothing is refused (no empty turns)
          D4 the event records the digest hash, so "what Decide saw" is auditable
        """
        ops = (diff or {}).get("ops")
        if not isinstance(ops, list) or not ops:
            raise ValueError("D3: a Decide turn must contain >=1 op")
        for i, o in enumerate(ops):
            if not isinstance(o, dict):
                raise ValueError("op %d is not an object" % i)
            kind = o.get("op")
            if kind not in self.DECIDE_OPS:
                raise ValueError("D1: op %d is %r; Decide may only change the graph "
                                 "(%s)" % (i, kind, ",".join(self.DECIDE_OPS)))
            extra = set(o) - self.DECIDE_ALLOWED_KEYS[kind]
            if extra:
                raise ValueError("D2: op %d (%s) carries unknown keys %s - Decide "
                                 "cannot smuggle non-graph data" % (i, kind, sorted(extra)))
        applied = []
        for o in ops:
            k = o["op"]
            if k == "add_fact":
                applied.append(self.add_fact(o.get("text", ""), o.get("evidence", ""),
                                             o.get("source", "decide"),
                                             o.get("confidence", "medium"),
                                             [t for t in (o.get("tag") or "").split(",") if t]))
            elif k == "add_step":
                applied.append(self.add_step(o.get("intends", ""),
                                             [f for f in (o.get("from") or "").split(",") if f]
                                             if isinstance(o.get("from"), str) else
                                             (o.get("from") or []),
                                             o.get("tool", ""), o.get("priority", 5),
                                             o.get("goal", "")))
            elif k == "close_step":
                nf = o.get("new_fact") or ""
                self.close_step(o.get("id", ""), o.get("status", "done"),
                                [x for x in nf.split(",") if x], o.get("finding") or None)
                applied.append(o.get("id"))
            elif k == "set_priority":
                sid = o.get("id", "")
                if sid not in self.g["steps"]:
                    raise ValueError("unknown step %s" % sid)
                self.append({"kind": "step_repr", "id": sid,
                             "priority": int(o.get("priority", 5))})
                applied.append(sid)
            elif k == "add_goal":
                applied.append(self.add_goal(o.get("text", ""), o.get("parent", "")))
            elif k == "meet_goal":
                self.meet_goal(o.get("id", ""), o.get("status", "met"))
                applied.append(o.get("id"))
            elif k == "add_finding":
                applied.append(self.add_finding(o.get("title", ""),
                                                o.get("severity", "medium"),
                                                o.get("evidence", ""),
                                                o.get("request", ""), o.get("response", "")))
        dsha = digest_sha or digest_hash(self.digest())
        self.append({"kind": "decide", "ops": len(ops), "applied": applied,
                     "digest_sha": dsha})
        return applied

    def decide_stats(self):
        runs = [e for e in self.events if e.get("kind") == "decide"]
        return {"decide_runs": len(runs),
                "last_ops": (runs[-1]["ops"] if runs else 0),
                "with_digest": sum(1 for r in runs if r.get("digest_sha"))}

    def stat(self):
        return {"facts": len(self.g["facts"]), "steps": len(self.g["steps"]),
                "pending": len(self.pending_steps()),
                "done": len([s for s in self.g["steps"].values() if s.get("status") == "done"]),
                "discarded": len([s for s in self.g["steps"].values()
                                  if s.get("status") == "discarded"]),
                "goals_open": len(self.open_goals()),
                "goals_met": len([g for g in self.g["goals"].values()
                                  if g.get("status") == "met"]),
                "findings": len(self.g["findings"]),
                "orphan_facts": len(self.orphan_facts()),
                "stale_steps": len(self.stale_steps())}

    def to_dot(self):
        out = ["digraph fgs {", '  rankdir=LR;',
               '  node [shape=box,style=rounded,fontsize=10];']
        for fid, f in self.g["facts"].items():
            out.append('  %s [label="%s %s",fillcolor="#dff",style="rounded,filled"];'
                       % (fid, fid, _esc(f["text"][:40])))
        for sid, s in self.g["steps"].items():
            color = {"pending": "#ffe", "testing": "#fdd", "done": "#dfd",
                     "discarded": "#eee"}.get(s.get("status"), "#fff")
            out.append('  %s [label="%s p%s\\n%s",fillcolor="%s",style="rounded,filled"];'
                       % (sid, sid, s.get("priority"), _esc(s["intends"][:40]), color))
            for f in s.get("from") or []:
                out.append("  %s -> %s;" % (f, sid))
            for f in s.get("new_facts") or []:
                out.append("  %s -> %s [style=dashed];" % (sid, f))
            if s.get("finding"):
                out.append("  %s -> %s [color=red];" % (sid, s["finding"]))
        for rid, r in self.g["findings"].items():
            out.append('  %s [label="%s %s\\n%s",shape=note,fillcolor="#fdd",'
                       'style="filled"];' % (rid, rid, r["severity"], _esc(r["title"][:30])))
        out.append("}")
        return "\n".join(out)


def digest_hash(text):
    import hashlib
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:16]


def _esc(s):
    return re.sub(r'["\\]', "'", s).replace("\n", " ")


# ------------------------------------------------------------------ CLI glue
def _parser():
    import argparse
    p = argparse.ArgumentParser(prog="rgkit fgs", add_help=True)
    s = p.add_subparsers(dest="cmd")
    q = s.add_parser("fact"); q.add_argument("--text", required=True)
    q.add_argument("--evidence", required=True); q.add_argument("--source", default="")
    q.add_argument("--confidence", default="medium", choices=["high", "medium", "low"])
    q.add_argument("--tag", default="")
    q = s.add_parser("step"); q.add_argument("--intends", required=True)
    q.add_argument("--from", dest="frm", required=True); q.add_argument("--tool", default="")
    q.add_argument("--priority", type=int, default=5); q.add_argument("--goal", default="")
    q = s.add_parser("close"); q.add_argument("--id", required=True)
    q.add_argument("--status", required=True, choices=["done", "discarded", "testing"])
    q.add_argument("--new-fact", default=""); q.add_argument("--finding", default="")
    q = s.add_parser("goal"); q.add_argument("--text", required=True)
    q.add_argument("--parent", default="")
    q = s.add_parser("meet"); q.add_argument("--id", required=True)
    q.add_argument("--status", default="met", choices=["met", "abandoned"])
    q = s.add_parser("finding"); q.add_argument("--title", required=True)
    q.add_argument("--severity", default="medium", choices=list(SEV))
    q.add_argument("--evidence", required=True)
    q.add_argument("--request", default=""); q.add_argument("--response", default="")
    q = s.add_parser("digest"); q.add_argument("--max-facts", type=int, default=40)
    q.add_argument("--max-steps", type=int, default=12)
    q = s.add_parser("decide"); q.add_argument("--diff", required=True)
    q = s.add_parser("stat"); q = s.add_parser("show"); q = s.add_parser("dot")
    return p


def cli(args, path):
    g = FGS(path)
    ns = _parser().parse_args(args or ["digest"])
    c = ns.cmd or "digest"
    if c == "fact":
        return "fact %s" % g.add_fact(ns.text, ns.evidence, ns.source, ns.confidence,
                                      [t for t in ns.tag.split(",") if t])
    if c == "step":
        return "step %s" % g.add_step(ns.intends, ns.frm.split(","), ns.tool,
                                      ns.priority, ns.goal)
    if c == "close":
        g.close_step(ns.id, ns.status,
                     [x for x in ns.new_fact.split(",") if x],
                     ns.finding or None)
        return "closed %s -> %s" % (ns.id, ns.status)
    if c == "goal":
        return "goal %s" % g.add_goal(ns.text, ns.parent)
    if c == "meet":
        g.meet_goal(ns.id, ns.status)
        return "goal %s -> %s" % (ns.id, ns.status)
    if c == "finding":
        return "finding %s" % g.add_finding(ns.title, ns.severity, ns.evidence,
                                            ns.request, ns.response)
    if c == "digest":
        return g.digest(ns.max_facts, ns.max_steps)
    if c == "decide":
        import json as _j
        diff = _j.loads(open(ns.diff, encoding="utf-8").read())
        dsha = digest_hash(g.digest())
        applied = g.decide(diff, dsha)
        return "decide applied %d op(s): %s  (digest %s)" % (len(applied), applied, dsha)
    if c == "stat":
        st = g.stat(); st.update(g.decide_stats())
        return json.dumps(st, ensure_ascii=False)
    if c == "show":
        return json.dumps(g.g, ensure_ascii=False, indent=1)
    if c == "dot":
        return g.to_dot()
    return __doc__


if __name__ == "__main__":
    import sys
    print(cli(sys.argv[1:], os.environ.get("FGS", "fgs.jsonl")))
