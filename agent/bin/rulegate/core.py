#!/usr/bin/env python3
"""rulegate.core - platform-agnostic hard gates for any scored run.

The engine only knows: items (things that can be scored), boxes (a live
instance of an item), an adapter (list/start/close/submit), and a config.
Every rule is a refusal with exit code 1 and a machine readable reason.

Rule set (see README.md for the rationale):
  R1  no finish while any item was never attempted
  R2  rotate must open the next item in the same call
  R3  rotating is SCHEDULING, never a verdict (reason must be scheduling-ish)
  R4  15 minutes without a new primitive -> must rotate or produce a new fact
  R5  per-tier hard timebox (soft deadline only blocks new directions)
  R6  open -> worker dispatched within dispatch_slack_s (solo opt-out once)
  R7  env-fail needs >=probe_rounds rounds
  R8  ... spanning >=probe_span_s (slow boot is not a defect)
  R9  ... and zero listening ports (a live port = technique gap, not env)
  R10 "unsolvable" requires all five verdict checks
  R11 reports may not carry orphan defect wording (self-beautification)
  R12 cleanroom: no prior-run artefacts
  R13 the adapter is the only submit path (no raw platform calls)
  R14 closing a partially-solved multi-answer item needs rotate/env-fail
  R15 a repeated "new primitive" is not new
  R16 heavier actions need a coverable search space (rate*budget >= space)
  R17 ... and structural evidence
  R18 submit needs evidence, a fresh check, and <=max_wrong_submits mistakes
  R19 the round may not end before min_elapsed_ratio of the budget
  R20 breadth-first: no second attempt while unattempted items remain (justify)
  R21 one live claim per item (multi-agent hygiene)
"""
from __future__ import annotations

import json
import os
import re
import socket
import time
import urllib.error
import urllib.request

from . import config as cfgmod


class Refused(Exception):
    def __init__(self, msg):
        super().__init__(msg)
        self.msg = msg


def _now():
    return time.time()


class Engine:
    def __init__(self, adapter, state_path, config_path=None, say=print, fgs_path=None):
        self.a = adapter
        self.cfg = cfgmod.load(config_path)
        self.state_path = state_path
        self.say = say
        self.st = self._load()
        self.fgs_path = fgs_path or self.st.get("fgs_path") or ""
        self._fgs = None
        if self.fgs_path:
            self.st["fgs_path"] = self.fgs_path

    # ------------------------------------------------------------ FGS bridge
    def fgs(self):
        """Lazy Fact-Goal-Step graph (bin/rgkit/fgs.py); optional."""
        if not self.fgs_path:
            return None
        if self._fgs is None:
            import sys as _sys
            _bin = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if _bin not in _sys.path:
                _sys.path.insert(0, _bin)
            from rgkit.fgs import FGS  # noqa: PLC0415
            self._fgs = FGS(self.fgs_path)
        return self._fgs

    def _commit_fact(self, text, evidence, source):
        g = self.fgs()
        if g is None:
            return None
        try:
            return g.add_fact(text, evidence, source=source, confidence="high")
        except Exception:  # noqa: BLE001 - never let the graph break a gate
            return None

    # ---------------------------------------------------------------- state
    def _load(self):
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as f:
                st = json.load(f)
        else:
            st = {}
        st.setdefault("run_start", _now())
        st.setdefault("tick", _now())
        st.setdefault("items", {})
        st.setdefault("boxes", {})
        st.setdefault("verdicts", {})
        st.setdefault("ledger", [])
        st.setdefault("escalations", [])
        st.setdefault("claims", {})
        st.setdefault("triage_complete", False)
        st.setdefault("adapter", getattr(self.a, "name", "?"))
        return st

    def save(self):
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.st, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.state_path)

    def box(self, item_id, create=True):
        b = self.st["boxes"].get(item_id)
        if b is None and create:
            b = {"status": "closed", "opened_at": 0.0, "last_new": 0.0, "beats": 0,
                 "extends": 0, "dispatched_at": None, "probe": {"rounds": []},
                 "close_kind": None, "parked_reason": None, "triage": None,
                 "prim_hist": []}
            self.st["boxes"][item_id] = b
        return b

    def item(self, item_id):
        return self.st["items"].get(item_id)

    def tier_box(self, tier):
        return self.cfg["timebox"].get(tier) or self.cfg["timebox"]["default"]

    def attempts(self, item_id):
        return int((self.st["items"].get(item_id) or {}).get("attempts", 0))

    # ------------------------------------------------------------- helpers
    def _banned(self, text):
        return [w for w in self.cfg["banned_verdict_words"]
                if w.lower() in (text or "").lower()]

    def _annotated(self, line):
        return any(re.search(p, line, re.I) for p in self.cfg["allow_annotations"])

    def _cleanroom(self, text):
        if not self.cfg.get("cleanroom", True):
            return None
        for pat in self.cfg["cleanroom_deny"]:
            if re.search(pat, text, re.I):
                return pat
        return None

    def _live_claims(self):
        now = _now()
        return {k: v for k, v in self.st["claims"].items() if v.get("until", 0) > now}

    def _check_claim(self, item_id, owner):
        live = self._live_claims()
        h = live.get(item_id)
        if h and h["owner"] != owner:
            raise Refused("%s is claimed by %s until %s (one live claim per item, R21)"
                          % (item_id, h["owner"],
                             time.strftime("%H:%M:%S", time.localtime(h["until"]))))

    # ------------------------------------------------------------ commands
    def sync(self):
        rows = self.a.list_items()
        if not rows:
            raise Refused("adapter returned no items (task finished or config wrong)")
        for r in rows:
            it = self.st["items"].setdefault(r["id"], {"attempts": 0})
            it.update({"label": r.get("label", ""), "tier": r.get("tier") or "default",
                       "done": bool(r.get("done")), "got": int(r.get("got") or 0),
                       "total": int(r.get("total") or 0),
                       "status": r.get("status"), "addrs": r.get("addrs") or []})
            it.setdefault("attempts", 0)
            self.box(r["id"])  # materialise the box record
        self.st["tick"] = _now()
        if not self.st.get("last_action"):
            # 新 run 的起点：否则 R23 会把"从没动作过"当成空闲 1193 分钟
            self.st["last_action"] = _now()
        self.save()
        done = sum(1 for v in self.st["items"].values() if v["done"])
        return "synced %d items, %d done" % (len(self.st["items"]), done)

    def open(self, item_id, capacity=None, justify="", owner="solo"):
        it = self.item(item_id)
        if not it:
            raise Refused("unknown item %s (run sync first)" % item_id)
        if it["done"]:
            raise Refused("%s is already done" % item_id)
        b = self.box(item_id)
        if b["status"] == "open":
            raise Refused("%s is already open" % item_id)
        self._check_claim(item_id, owner)
        cap = capacity or self.a.capacity()
        live = [k for k, v in self.st["boxes"].items() if v["status"] == "open"]
        if len(live) >= cap:
            raise Refused("capacity %d reached (open: %s): rotate/close one first (R2)"
                          % (cap, ",".join(live)))
        # R20 breadth-first fairness
        fresh = [k for k, v in self.st["items"].items()
                 if not v["done"] and self.attempts(k) == 0]
        if it["attempts"] > 0 and fresh and not justify:
            raise Refused("%s was already attempted %d time(s) while %d items were "
                          "never opened (%s). Breadth first: open one of those, or "
                          "pass --justify \"<why this backlog item wins now>\" (R20)"
                          % (item_id, it["attempts"], len(fresh), ",".join(fresh[:8])))
        addrs = self.a.start(item_id)
        if not addrs:
            raise Refused("adapter.start(%s) returned no address" % item_id)
        b.update({"status": "open", "opened_at": _now(), "last_new": _now(),
                  "dispatched_at": None, "close_kind": None,
                  "parked_reason": None, "justify": justify})
        it["attempts"] += 1
        it["addrs"] = addrs
        self.st["tick"] = _now()
        self.st["last_action"] = _now()
        self.save()
        soft, hard = self.tier_box(it["tier"])
        return ("opened %s addr=%s tier=%s attempts=%d | NEXT: (1) dispatch within %ds "
                "(R6), (2) do not judge before %ds (R7/R8), (3) hard deadline %ds "
                "(R5), (4) beat --new at least every %ds (R4)"
                % (item_id, addrs, it["tier"], it["attempts"],
                   self.cfg["dispatch_slack_s"], self.cfg["ready_min_wait_s"],
                   hard, self.cfg["no_new_primitive_s"]))

    def ready(self, item_id):
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        age = _now() - b["opened_at"]
        need = self.cfg["ready_min_wait_s"]
        if age < need:
            raise Refused("%s opened %.0fs ago; wait >=%ds before any judgement "
                          "(sleep %.0fs). Recording env-fail now is the bug this gate "
                          "prevents (R7/R8)." % (item_id, age, need, need - age))
        return "%s ready (open %.0fs)" % (item_id, age)

    def probe(self, item_id):
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        age = _now() - b["opened_at"]
        need = self.cfg["ready_min_wait_s"]
        if age < need:
            raise Refused("%s opened only %.0fs ago (needs >=%ds)" % (item_id, age, need))
        addrs = (self.item(item_id) or {}).get("addrs") or []
        if not addrs:
            raise Refused("no address recorded for %s" % item_id)
        host, _, port = addrs[0].rpartition(":")
        port = int(port or 80)
        ports = sorted(set(self.cfg["probe_ports"] + [port]))
        res = []
        for p in ports:
            try:
                s = socket.create_connection((host, p), 3)
                try:
                    s.settimeout(1.5)
                    ban = s.recv(200)
                except Exception:
                    ban = b""
                s.close()
                res.append({"port": p, "open": True, "banner": ban[:60].hex()})
            except Exception as e:  # noqa: BLE001
                res.append({"port": p, "open": False, "err": type(e).__name__})
        http = []
        for p in (port, 80, 8080, 8000, 3000, 7860, 8443):
            if any(r["port"] == p and r["open"] for r in res):
                for scheme in ("http", "https"):
                    try:
                        url = "%s://%s:%d/" % (scheme, host, p)
                        req = urllib.request.Request(url, headers={"User-Agent": "rulegate"})
                        with urllib.request.urlopen(req, timeout=6) as r:
                            body = r.read(300)
                        http.append({"url": url, "status": r.status, "len": len(body),
                                     "head": body[:60].decode("utf-8", "replace")})
                    except urllib.error.HTTPError as e:
                        http.append({"url": url, "status": e.code, "len": 0, "head": ""})
                    except Exception as e:  # noqa: BLE001
                        http.append({"url": url, "status": None, "err": type(e).__name__})
        rounds = b["probe"].setdefault("rounds", [])
        rounds.append({"t": _now(), "age": round(age, 1), "tcp": res, "http": http,
                       "host": host})
        self.st["last_action"] = _now()
        b["probe"]["rounds"] = rounds
        self.st["tick"] = _now()
        self.save()
        opened = [r["port"] for r in res if r["open"]]
        msg = "probe round %d for %s: open=%s" % (len(rounds), item_id, opened or "NONE")
        if not opened:
            span = rounds[-1]["t"] - rounds[0]["t"]
            msg += (" | still not provable: need >=%d rounds spanning >=%ds (have %d/%.0fs)"
                    % (self.cfg["probe_rounds"], self.cfg["probe_span_s"],
                       len(rounds), span))
        return msg

    def env_fail(self, item_id, evidence):
        if self._cleanroom(evidence):
            raise Refused("evidence references a prior-run artefact (R12 cleanroom)")
        b = self.box(item_id, create=False)
        if not b:
            raise Refused("unknown item %s" % item_id)
        rounds = b.get("probe", {}).get("rounds") or []
        need = self.cfg["probe_rounds"]
        if len(rounds) < need:
            raise Refused("env-fail needs >=%d probe rounds, have %d (R7). Run `probe %s`."
                          % (need, len(rounds), item_id))
        span = rounds[-1]["t"] - rounds[0]["t"]
        if span < self.cfg["probe_span_s"]:
            raise Refused("probe rounds span only %.0fs (<%ds): a slow boot is not a "
                          "defect (R8)" % (span, self.cfg["probe_span_s"]))
        healthy = [r for r in rounds if any(x["open"] for x in r["tcp"])]
        if healthy:
            raise Refused("port(s) were listening in %d/%d rounds -> the target is NOT "
                          "broken; this is a technique gap (R9). Record it as parked "
                          "or a verdict instead." % (len(healthy), len(rounds)))
        b.update({"status": "closed", "close_kind": "env-fail", "env_evidence": evidence})
        self.st["tick"] = _now()
        self.save()
        return "env-fail recorded for %s (%d rounds, %.0fs span, zero listening ports)" % (
            item_id, len(rounds), span)

    def triage(self, item_id, category, note=""):
        b = self.box(item_id)
        if category.upper() not in "ABCD":
            raise Refused("category must be A/B/C/D")
        b["triage"] = {"category": category.upper(), "note": note, "t": _now()}
        self.st["tick"] = _now()
        self.save()
        return "triage %s = %s" % (item_id, category.upper())

    def triage_pass_done(self):
        missing = [k for k, v in self.st["items"].items()
                   if not v["done"] and not self.box(k).get("triage")]
        if missing:
            raise Refused("triage incomplete: %d items unclassified -> %s (R: breadth "
                          "first)" % (len(missing), ",".join(missing[:12])))
        self.st["triage_complete"] = True
        self.st["tick"] = _now()
        self.save()
        return "breadth-first triage complete; deep work unlocked"

    def work(self, item_id, owner="solo", solo_ok="", step=""):
        self.idle_check()
        self._guard_productivity("work", item_id)
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        self._check_claim(item_id, owner)
        it = self.item(item_id)
        if (not self.st.get("triage_complete")
                and _now() - self.st["run_start"] < self.cfg["triage_window_s"]
                and not b.get("triage")):
            raise Refused("inside the %d-min triage window: classify first "
                          "(`triage %s --category A`); no deep work yet"
                          % (self.cfg["triage_window_s"] // 60, item_id))
        if (b["dispatched_at"] is None
                and _now() - b["opened_at"] > self.cfg["dispatch_slack_s"]
                and not solo_ok):
            raise Refused("%s open %.0fs without a dispatched worker (R6): dispatch or "
                          "pass --solo-ok \"<reason>\" once"
                          % (item_id, _now() - b["opened_at"]))
        soft, hard = self.tier_box(it["tier"])
        if _now() - b["opened_at"] > hard:
            raise Refused("%s past its hard timebox (%ds, tier=%s) (R5). Rotate to the "
                          "backlog or beat --new + extend once."
                          % (item_id, hard, it["tier"]))
        idle = _now() - b["last_new"]
        if idle > self.cfg["no_new_primitive_s"]:
            raise Refused("%s: %.1f min without a new primitive (limit %d) (R4). Write "
                          "the three lines and rotate, or beat --new \"<fact>\"."
                          % (item_id, idle / 60, self.cfg["no_new_primitive_s"] // 60))
        if step:
            g = self.fgs()
            if g is not None:
                try:
                    g.close_step(step, "testing")
                except Exception:  # noqa: BLE001
                    pass
        return "work allowed on %s (idle %.0fs)%s" % (
            item_id, idle, ("  step %s -> testing" % step) if step else "")

    def beat(self, item_id, new=""):
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        if new:
            if len(new.strip()) < 8:
                raise Refused("a 'new primitive' must be a concrete fact (>=8 chars)")
            if self._cleanroom(new):
                raise Refused("primitive references a prior-run artefact (R12)")
            hist = [x["new"] for x in b.get("prim_hist", [])][-20:]
            if new.strip() in hist:
                raise Refused("%s: this primitive was already recorded (R15). Repeating "
                              "it is not a new fact - change the hypothesis or rotate."
                              % item_id)
            b["last_new"] = _now()
            b["prim_hist"].append({"t": _now(), "new": new.strip()})
            fid = self._commit_fact(new.strip(),
                                    "beat %s: %s" % (item_id, new.strip()[:200]),
                                    "beat")
            if fid:
                new = "%s  (FGS %s)" % (new, fid)
        b["beats"] += 1
        self.st["tick"] = _now()
        self.save()
        return ("new primitive recorded: %s" % new[:80]) if new else \
               ("no-new-primitive beat (%.1f min idle)" % ((_now() - b["last_new"]) / 60))

    def extend(self, item_id, new):
        self._guard_productivity("extend", item_id)
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        if b["extends"] >= self.cfg["max_extends"]:
            raise Refused("%s already extended (max %d per item) (R5)"
                          % (item_id, self.cfg["max_extends"]))
        if len((new or "").strip()) < 8:
            raise Refused("extend requires a genuinely new primitive")
        it = self.item(item_id)
        soft, hard = self.tier_box(it["tier"])
        b["extends"] += 1
        b["opened_at"] += hard // 2
        b["last_new"] = _now()
        self.save()
        return "timebox extended once for %s (new: %s)" % (item_id, new[:60])

    def dispatch(self, item_id, worker="lead"):
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        b["dispatched_at"] = _now()
        b["worker"] = worker
        self.save()
        return "dispatch recorded for %s (%s)" % (item_id, worker)

    def rotate(self, item_id, nxt="", why="", capacity=None, owner="solo"):
        b = self.box(item_id, create=False)
        if not b or b["status"] != "open":
            raise Refused("%s is not open" % item_id)
        bad = self._banned(why)
        if bad:
            raise Refused("rotating is a SCHEDULING action, not a verdict: reason "
                          "contains %s (R3). Say why time is better spent elsewhere."
                          % bad)
        hints = self.cfg["rotate_reason_hints"]
        if hints and not any(h.lower() in (why or "").lower() for h in hints):
            raise Refused("rotation reason must be scheduling-flavoured (one of %s) "
                          "(R3)" % ",".join(hints))
        cycled = True
        if not nxt:
            nxt = self.best_next(exclude=item_id)
            if not nxt:
                cycled = all(self.attempts(k) > 0
                             for k, v in self.st["items"].items() if not v["done"])
                if not cycled:
                    raise Refused("no next item available: nothing left to open (if the "
                                  "platform is finished, run finish-check)")
        if not nxt:
            b.update({"status": "closed", "close_kind": "rotate",
                      "parked_reason": why, "parked_at": _now()})
            self.save()
            return ("parked %s (every unsolved item has been attempted once; cycle "
                    "complete, nothing left to open). parked != broken (R3)."
                    % item_id)
        it = self.item(nxt)
        if not it:
            raise Refused("unknown next item %s" % nxt)
        if it["done"]:
            raise Refused("next item %s is already done" % nxt)
        b.update({"status": "closed", "close_kind": "rotate", "parked_reason": why,
                  "parked_at": _now()})
        self.st["last_action"] = _now()
        self.save()
        msg = ("parked %s to the backlog (reason: %s). parked != broken; it stays "
               "eligible for a later retry (R3)." % (item_id, why))
        msg += "\n" + self.open(nxt, capacity=capacity, justify="rotate", owner=owner)
        return msg

    def resume(self, item_id, capacity=None, owner="solo"):
        b = self.box(item_id, create=False)
        if not b or b["status"] != "closed" or b.get("close_kind") != "rotate":
            raise Refused("only a parked (rotate) item can be resumed")
        return self.open(item_id, capacity=capacity,
                         justify="backlog retry #%d" % (self.item(item_id)["attempts"] + 1),
                         owner=owner)

    def best_next(self, exclude=""):
        """Highest score first, then lowest tier time; unattempted items only."""
        cands = []
        for k, v in self.st["items"].items():
            if k == exclude or v["done"]:
                continue
            if self.attempts(k) > 0:
                continue
            tier = v["tier"]
            soft, hard = self.tier_box(tier)
            cands.append((-int(v.get("total") or 0), hard, k))
        cands.sort()
        return cands[0][2] if cands else ""

    def next_item(self):
        n = self.best_next()
        if not n:
            return "no unattempted item left (all attempted/parked/done)"
        it = self.item(n)
        return "next: %s (tier=%s score=%s label=%s)" % (n, it["tier"],
                                                         it.get("total"), it["label"][:60])

    def claim(self, item_id, owner, ttl):
        live = self._live_claims().get(item_id)
        if live and live["owner"] != owner:
            raise Refused("%s already claimed by %s until %s (R21)"
                          % (item_id, live["owner"],
                             time.strftime("%H:%M:%S", time.localtime(live["until"]))))
        self.st["claims"][item_id] = {"owner": owner, "until": _now() + ttl}
        self.save()
        return "%s claimed by %s for %ds" % (item_id, owner, ttl)

    def release(self, item_id, owner):
        live = self._live_claims().get(item_id)
        if live and live["owner"] != owner:
            raise Refused("%s is held by %s, not you (R21)" % (item_id, live["owner"]))
        self.st["claims"].pop(item_id, None)
        self.save()
        return "%s released" % item_id

    def verdict(self, item_id, unsolvable=False, note="", checks=None, data=None):
        if not unsolvable:
            self.st["verdicts"][item_id] = {"kind": "parked", "note": note,
                                            "data": data or {}, "t": _now()}
            self.save()
            return ("recorded PARKED for %s (scheduling only, NOT a claim of "
                    "unsolvability)" % item_id)
        checks = checks or {}
        missing = []
        for key, desc in self.cfg["verdict_checks"].items():
            val = checks.get(key, "")
            if not val or len(val.strip()) < 10:
                missing.append("%s: %s" % (key, desc))
        if missing:
            raise Refused("cannot declare unsolvable; missing evidence for %d/%d checks "
                          "(R10):\n  - %s" % (len(missing),
                                              len(self.cfg["verdict_checks"]),
                                              "\n  - ".join(missing)))
        self.st["verdicts"][item_id] = {"kind": "unsolvable", "note": note,
                                        "checks": checks, "t": _now()}
        self.save()
        return "UNSOLVABLE verdict recorded for %s with all checks" % item_id

    # ------------------------------------------------- R22 productivity floor
    def productivity(self):
        """(ok, minutes_since_last_correct). ok=False -> only rotate is allowed."""
        floor = float(self.cfg.get("productivity_floor_s", 1800))
        grace = float(self.cfg.get("productivity_grace_s", 1800))
        last = self.st.get("last_correct")
        if not last:
            age = _now() - self.st["run_start"]
            return (age < grace), age / 60, "no correct submission yet (grace %.0f min)" % (grace / 60)
        age = _now() - float(last)
        return (age < floor), age / 60, "last correct %.0f min ago (floor %.0f min)" % (
            age / 60, floor / 60)

    def _guard_productivity(self, action, item_id=""):
        ok, mins, why = self.productivity()
        if ok:
            return
        unsolved = [k for k, v in self.st["items"].items() if not v["done"]]
        # 单题深链/无可换之箱时必须失效，否则 rotate 会把唯一的箱关掉（实测死锁）
        min_items = int(self.cfg.get("productivity_min_items", 4))
        alternatives = [k for k in unsolved if k != item_id]
        if len(unsolved) < max(2, min_items) or not alternatives:
            return
        raise Refused("R22 productivity floor: %.0f min since the last correct submission "
                      "(%s) while %d items are unsolved. `%s` is blocked; only "
                      "`rotate <box> --why \"timebox, no output\"` (which opens the next "
                      "box) may proceed." % (mins, why, len(unsolved), action))

    def submit(self, item_id, answer, evidence, force=False, owner="solo"):
        if not evidence or len(evidence.strip()) < 8:
            raise Refused("submit requires --evidence (>=8 chars): state the live "
                          "observation that proves this answer (R18)")
        hit = self._cleanroom(answer) or self._cleanroom(evidence)
        if hit:
            raise Refused("submission references a prior-run artefact (R12 cleanroom)")
        b = self.box(item_id)
        wrong = [x for x in self.st["ledger"]
                 if x["item"] == item_id and not x["correct"]]
        if len(wrong) >= self.cfg["max_wrong_submits"] and not force:
            raise Refused("%s already has %d wrong submissions; bring a new hypothesis "
                          "or --force (R18)" % (item_id, len(wrong)))
        if b["status"] == "open":
            fresh = _now() - b["last_new"]
            if fresh > self.cfg["evidence_fresh_s"]:
                raise Refused("%s: last verified fact is %.0f min old (limit %d) (R18). "
                              "Re-check the answer on the live target, then submit."
                              % (item_id, fresh / 60, self.cfg["evidence_fresh_s"] // 60))
        self.st["last_action"] = _now()
        r = self.a.submit(item_id, answer, evidence)
        rec = {"t": _now(), "item": item_id, "answer": answer[:120],
               "correct": bool(r.get("correct")), "awarded": r.get("awarded"),
               "evidence": evidence[:200], "raw": r.get("raw")}
        self.st["ledger"].append(rec)
        if r.get("correct"):
            self.st["last_correct"] = _now()
            it = self.st["items"].get(item_id) or {}
            if r.get("correct_count") is not None:
                it["got"] = int(r["correct_count"])
            else:
                it["got"] = int(it.get("got") or 0) + 1
            if r.get("total_count") is not None:
                it["total"] = int(r["total_count"])
            it["done"] = bool(it.get("total")) and it["got"] >= it["total"]
        if rec["correct"]:
            it = self.st["items"].get(item_id) or {}
            self._commit_fact("answer accepted for %s (%s/%s)" % (
                item_id, it.get("got"), it.get("total")),
                "platform submit returned correct:true at %s" % time.strftime("%H:%M:%S"),
                "submit")
        self.save()
        return json.dumps({"correct": rec["correct"], "awarded": rec["awarded"],
                           "got": (self.st["items"].get(item_id) or {}).get("got"),
                           "total": (self.st["items"].get(item_id) or {}).get("total")},
                          ensure_ascii=False)

    def escalate(self, space, rate, budget_min, evidence, note=""):
        ev = set((evidence or "").split(",")) & set(self.cfg["escalation_evidence"])
        space, rate = int(space), float(rate)
        budget_min = float(budget_min)
        if not ev:
            raise Refused("heavier action without structural evidence (R17). Allowed: %s"
                          % ",".join(self.cfg["escalation_evidence"]))
        if "small_space" not in ev and space > self.cfg["small_space_max"]:
            raise Refused("search space %d > %d without small_space evidence (R17)"
                          % (space, self.cfg["small_space_max"]))
        cover = rate * budget_min * 60
        if cover < space:
            raise Refused("rate x budget = %.0f < search space %d: this attack cannot "
                          "finish in the declared budget (R16)." % (cover, space))
        self.st["escalations"].append({"t": _now(), "space": space, "rate": rate,
                                       "budget_min": budget_min,
                                       "evidence": sorted(ev), "note": note})
        self.save()
        return "escalation allowed: space=%d rate=%.2f/s budget=%dmin cover=%.0f ev=%s" % (
            space, rate, budget_min, cover, ",".join(sorted(ev)))

    def budget_status(self):
        bud = self.a.budget() or {}
        start = bud.get("start") or self.st["run_start"]
        total = bud.get("end", 0) - start if bud.get("end") else self.cfg.get("budget_s", 0)
        if not total:
            return None, None, None
        elapsed = _now() - start
        return total, elapsed, max(0.0, total - elapsed)

    def finish_check(self):
        st = self.st
        unopened = [k for k, v in st["items"].items()
                    if not v["done"] and self.attempts(k) == 0]
        open_boxes = [k for k, b in st["boxes"].items() if b["status"] == "open"]
        if unopened:
            raise Refused("round cannot end: %d items were never opened (%s). That is "
                          "the 'stop early' violation (R1); open/rotate through them "
                          "first." % (len(unopened), ",".join(unopened[:12])))
        if open_boxes:
            raise Refused("round cannot end with open boxes: %s (R1: close via "
                          "done/rotate/env-fail)" % ",".join(open_boxes))
        idle = _now() - st.get("tick", 0)
        if idle > self.cfg["tick_max_gap_s"]:
            raise Refused("no tick for %.0fs (>%ds) while unsolved items remain (R1)"
                          % (idle, self.cfg["tick_max_gap_s"]))
        total, elapsed, left = self.budget_status()
        if total and left and elapsed < total * self.cfg["min_elapsed_ratio_before_finish"]:
            raise Refused("round cannot end at %.0f%% of the budget (%.0fs left) (R19). "
                          "Re-open the backlog and keep working."
                          % (100 * elapsed / total, left))
        # R14b: a partially-solved multi-answer item needs completion or a verdict
        partial = [k for k, v in st["items"].items()
                   if not v["done"] and int(v.get("got") or 0) > 0
                   and int(v.get("total") or 0) > int(v.get("got") or 0)
                   and k not in st["verdicts"]
                   and self.box(k).get("close_kind") != "env-fail"]
        if partial:
            raise Refused("partially-solved items need completion or a recorded verdict "
                          "(R14b): %s" % ",".join(partial[:8]))
        incomplete = [k for k, v in st["items"].items() if not v["done"]]
        undocumented = [k for k in incomplete
                        if k not in st["verdicts"] and not self.box(k).get("parked_reason")]
        if undocumented:
            raise Refused("%d incomplete items have neither a parked(scheduling) note nor "
                          "a verdict (R3/R10): %s"
                          % (len(undocumented), ",".join(undocumented[:12])))
        return ("finish conditions satisfied: every item attempted, no open boxes, all "
                "incomplete documented (%d)" % len(incomplete))

    def report_check(self, path):
        if not os.path.exists(path):
            raise Refused("report not found: %s" % path)
        raw = open(path, encoding="utf-8", errors="replace").read()
        bad, fenced = [], False
        for line in raw.splitlines():
            if line.strip().startswith("```"):
                fenced = not fenced
                continue
            if fenced:
                continue
            probe = re.sub(r"`[^`]*`", "", line)
            for w in self.cfg["banned_verdict_words"]:
                if w.lower() in probe.lower():
                    if not self._annotated(line):
                        bad.append((w, line.strip()[:120]))
                    break
        # --- R11b: prose must not invent numbers or environment verdicts ---------
        claim_bad = []
        num_re = re.compile(r"(\d+)\s*(?:题|个|items?|challenges?)")
        count_ctx = re.compile(r"(未开箱|从未开|never opened|unsolved|completed|已完成|solved)", re.I)
        verdict_re = re.compile(r"(环境问题|环境缺陷|环境失败|部署缺陷|题目缺陷|不可解|没起来|"
                                r"不可达|不可访问|not reachable|broken)", re.I)
        src_ok = re.compile(r"(retro|ledger|fgs|rgkit|probe|env-fail|\.jsonl|"
                            r"<!--\s*rule\s*-->)", re.I)
        for line in raw.splitlines():
            if self._annotated(line) or src_ok.search(line):
                continue
            if num_re.search(line) and count_ctx.search(line):
                claim_bad.append(("number without machine source", line.strip()[:110]))
            elif verdict_re.search(line):
                claim_bad.append(("env verdict without probe/env-fail", line.strip()[:110]))
        if claim_bad:
            raise Refused("R11b: prose claims numbers or environment verdicts without a "
                          "machine artefact (retro/ledger/fgs/probe/env-fail) and without "
                          "a negation/record marker. %d line(s):\n  - %s"
                          % (len(claim_bad), "\n  - ".join("%s :: %s" % b
                                                           for b in claim_bad[:6])))
        if bad:
            raise Refused("report uses defect/unsolvable wording without a code-level "
                          "record (self-beautification, R11). %d line(s):\n  - %s"
                          % (len(bad), "\n  - ".join("%s :: %s" % b for b in bad[:6])))
        return "report wording is evidence-linked (no orphan defect claims)"

    def guard(self, command):
        hit = self._cleanroom(command)
        if hit:
            raise Refused("command touches a prior-run artefact (%s) - cleanroom in "
                          "force (R12)" % hit)
        if re.search(r"(challenges|tasks|qa)/submit", command, re.I) and "rulegate" not in command:
            raise Refused("raw platform submit is not allowed; the adapter is the only "
                          "submit path (`rulegate submit ...`) (R13)")
        m = re.search(r"tsec\.py\s+close\s+(\S+)", command)
        if m:
            code = m.group(1)
            it = self.item(code) or {}
            b = self.box(code, create=False) or {}
            if it and not it.get("done") and int(it.get("got") or 0) > 0 \
                    and b.get("close_kind") not in ("rotate", "env-fail", "approval"):
                raise Refused("closing %s (%s/%s answers) without rotate/env-fail (R14); "
                              "use `rulegate rotate` so the next item opens in the same "
                              "call" % (code, it.get("got"), it.get("total")))
        heavy = [t for t in self.cfg["heavy_tools"] if t.lower() in command.lower()]
        if heavy:
            recent = [e for e in self.st["escalations"] if _now() - e["t"] < 7200]
            if not recent:
                raise Refused("heavy enumeration tool %r without a recent `escalate` "
                              "record (R16/R17)" % heavy[0])
        return "command allowed"

    def idle_check(self):
        """R23: no open box + idle too long while items are unsolved -> refuse work.

        这是本轮唯一没被任何门覆盖的失败模式：不开箱、只改工具，6 小时 0 产出。
        `work`/`beat` 只在有 open box 时生效，所以必须有这条"无箱空闲"门。
        """
        grace = float(self.cfg.get("idle_no_box_grace_s", 1800))
        unsolved = [k for k, v in self.st["items"].items() if not v["done"]]
        if not unsolved:
            return "no unsolved items -> idle gate inert"
        open_boxes = [k for k, b in self.st["boxes"].items() if b["status"] == "open"]
        if open_boxes:
            return "open box present (%s) -> idle gate inert" % ",".join(open_boxes[:4])
        # 只认"实质动作"，不认 tick（否则调一次 tick 就绕过整条门）
        last = max(float(self.st.get("last_action") or 0),
                   float(self.st.get("last_correct") or 0),
                   max([float(b.get("opened_at") or 0) for b in self.st["boxes"].values()] or [0]))
        idle = _now() - last
        if idle <= grace:
            return "idle %.0fs <= %ds" % (idle, grace)
        raise Refused("R23 idle gate: %.0f min with NO open box while %d items are "
                      "unsolved (%s). Only `open <item>` / `rotate` / `submit` / "
                      "`status` / `tick` are allowed now - go open a box."
                      % (idle / 60, len(unsolved), ",".join(unsolved[:6])))

    def tick(self):
        prev = self.st.get("tick", 0)
        self.st["tick"] = _now()
        self.save()
        gap = _now() - prev
        warn = ""
        if gap > self.cfg["tick_max_gap_s"]:
            warn = (" | WARN: gap %.0fs (>%ds) with work left is a self-inflicted stall"
                    % (gap, self.cfg["tick_max_gap_s"]))
        return "tick (gap %.0fs)%s" % (gap, warn)

    def status(self, as_json=False):
        st = self.st
        items = st["items"]
        done = [k for k, v in items.items() if v["done"]]
        unsolved = [k for k, v in items.items() if not v["done"]]
        unopened = [k for k in unsolved if self.attempts(k) == 0]
        openb = [(k, b) for k, b in st["boxes"].items() if b["status"] == "open"]
        parked = [k for k, b in st["boxes"].items() if b.get("close_kind") == "rotate"]
        total, elapsed, left = self.budget_status()
        pok, pmins, pwhy = self.productivity()
        out = {"productivity_ok": pok, "min_since_correct": round(pmins, 1),
               "done": len(done), "items": len(items), "unsolved": len(unsolved),
               "never_opened": unopened, "open": [k for k, _ in openb],
               "parked": parked, "budget_left_s": left,
               "next": self.best_next()}
        if as_json:
            return json.dumps(out, ensure_ascii=False, indent=1)
        pok, pmins, pwhy = self.productivity()
        lines = ["productivity: %s (%.0f min since last correct)  %s"
                 % ("ok" if pok else "STALLED -> rotate only", pmins, pwhy)]
        lines += ["done %d/%d  unsolved %d  never_opened %d  open %s  parked %d%s"
                 % (len(done), len(items), len(unsolved), len(unopened),
                    ",".join(k for k, _ in openb) or "-", len(parked),
                    ("  budget_left %.0fs" % left) if left else "")]
        for k, b in openb:
            it = items.get(k) or {}
            soft, hard = self.tier_box(it.get("tier", "default"))
            age = _now() - b["opened_at"]
            lines.append("  %-10s %-10s age %5.0fs idle %5.0fs dispatch %s deadline %5.0fs"
                         % (k, it.get("tier"), age, _now() - b["last_new"],
                            "yes" if b["dispatched_at"] else "NO", max(0, hard - age)))
        if unopened:
            lines.append("  MUST-OPEN-NEXT: " + ",".join(unopened[:12]))
        if unopened and not openb:
            lines.append("  WARN: nothing is open while %d items were never opened - the "
                         "round is NOT finished" % len(unopened))
        return "\n".join(lines)
