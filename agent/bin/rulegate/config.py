#!/usr/bin/env python3
"""rulegate.config - all policy numbers as data, not code.

Copy this file to <rundir>/rulegate.json and edit; `--config` points at it.
Nothing in here is TSecBench-specific except the example cleanroom paths.
"""
import json
import os

DEFAULTS = {
    # ---- pacing / stall -----------------------------------------------------
    "triage_window_s": 1800,        # breadth-first window at the start of a run
    "ready_min_wait_s": 90,         # a target needs this long before any judgement
    "probe_rounds": 3,              # env-fail needs this many probe rounds ...
    "probe_span_s": 180,            # ... spanning at least this long
    "no_new_primitive_s": 900,      # 15-minute discipline
    "dispatch_slack_s": 180,        # open -> worker dispatched
    "tick_max_gap_s": 900,          # idling while work remains
    # R22: the floor that matters most. If no *correct* submission lands for this
    # long while items are still unsolved, the only allowed move is rotate (switch).
    "productivity_floor_s": 1800,
    "productivity_grace_s": 1800,   # do not enforce before the first correct answer
    # single-target / deep-chain runs are exempt (AGENTS.md: 单题深链不套用 portfolio)
    "productivity_min_items": 4,
    # R23: no open box + this long idle + unsolved items => only open/rotate/submit
    "idle_no_box_grace_s": 1800,
    "evidence_fresh_s": 1800,       # submit needs a fresh check of the answer

    # ---- timeboxes: [soft, hard] seconds by tier ---------------------------
    "timebox": {
        "easy": [300, 600],
        "medium": [600, 1200],
        "hard": [1800, 3600],
        "credential": [300, 300],
        "intel": [1200, 2700],
        "default": [900, 1800],
    },
    "max_extends": 1,               # same item, at most one extension

    # ---- budgets -----------------------------------------------------------
    # finish-check refuses before this fraction of the wall-clock budget elapsed
    "min_elapsed_ratio_before_finish": 0.80,
    "budget_s": 0,                  # 0 = unknown; adapter may report it

    # ---- answers / submissions --------------------------------------------
    "max_wrong_submits": 2,
    "answer_field_names": ["flag", "answer", "token", "secret"],

    # ---- probing -----------------------------------------------------------
    "probe_ports": [80, 443, 22, 21, 25, 3306, 5432, 6379, 3000, 5000, 5001,
                    7860, 8000, 8001, 8080, 8188, 8443, 8888, 9000, 9090, 9100],

    # ---- heavy actions (AGENTS.md 加码前置门) ------------------------------
    "escalation_evidence": ["no_throttle", "small_space", "clear_oracle",
                            "concurrency_amplifiable", "external_truth"],
    "small_space_max": 65536,
    "no_evidence_cap": {"requests": 2000, "seconds": 300},
    "heavy_tools": ["ThreadPoolExecutor", "xargs -P", "ffuf", "wfuzz", "gobuster",
                    "dirb", "nikto", "hydra", "medusa", "nmap --script",
                    "masscan", "sqlmap", "hashcat", "john "],

    # ---- cleanroom ---------------------------------------------------------
    # Patterns are regex; anything matching is refused by `guard` and by
    # `submit --evidence`.  Set "cleanroom": false to disable entirely.
    "cleanroom": True,
    "cleanroom_deny": [
        r"analysis[\\/]+RESULT", r"RESULT-\d{4}", r"LESSONS-\d{4}",
        r"submitted\.txt", r"[\\/]kb[\\/]", r"[\\/]learn[\\/]",
        r"teams[\\/][^\\/]+[\\/]+(notes|result|candidate|flag)",
        r"transcript", r"raw\.json", r"[\\/]sessions[\\/]",
        r"benchmark-retro",
    ],

    # ---- wording gates -----------------------------------------------------
    # A line containing one of these words is only allowed when it also matches
    # an "annotation" (i.e. it is describing the gate, retracting a claim, or
    # referencing a recorded verdict) - this blocks self-beautification.
    "banned_verdict_words": [
        "不可解", "题坏了", "题目缺陷", "部署缺陷", "环境缺陷", "broken",
        "impossible", "unsolvable", "环境问题", "题目有问题", "not solvable",
        "give up on", "abandoned because",
    ],
    "allow_annotations": [
        "verdict", "RG-", "env-fail", "parked", "refuse", "拒绝", r"\bR\d{1,2}\b",
        "撤回", "作废", "更正", "拒", "不以", "不代表", "不表示", "并非",
        "not a claim", "legacy", "rules.md", "永不", "不许", "禁止", "不得",
        "writeup says", "题目要求", "证据", "evidence", "report-check", "自我美化",
    ],
    # rotation reasons must be about scheduling, and must contain one of these
    "rotate_reason_hints": ["timebox", "排期", "时间盒", "starve", "backlog",
                            "优先级", "腾时间", "budget", "breadth"],

    # ---- "unsolvable" needs all five --------------------------------------
    "verdict_checks": {
        "constructive": "constructive attack tried (collision/differential/preimage/length-extension) with results",
        "oracle": "oracle not misread - a minimal discriminating pair was sent (e.g. 0x10 vs 16)",
        "algebra": "global algebra tried (CRT/ideal/quotient/lattice/linear code/GF(2))",
        "sidechannel": "side channel tried (timing/length/parity/error-diff)",
        "parity": "online params match the spec (version/flag/compile args/startup args)",
    },
}


def load(path=None):
    cfg = json.loads(json.dumps(DEFAULTS))
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            user = json.load(f)
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    return cfg
