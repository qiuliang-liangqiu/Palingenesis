#!/usr/bin/env python3
"""Sync the local agent tree into the docker build stage (dist/agent-image/stage).

Why this exists
---------------
2026-11-28 retro: the uploaded image (agent.tar.gz, 11-26 15:50) was built from
``dist/agent-image/stage``, but the source had moved on. 13 files drifted:

  * ``bin/board.py`` was added *after* the build -> the image spammed
    ``board.py not found: /root/.pi/agent/bin/board.py`` on every tool result;
  * ``bin/team_pool.py`` still had the 1200MB hard memory floor -> 31
    "dispatch refused: low memory", 0 workers for a whole eval;
  * ``bin/selfcheck.py`` / ``agent_entrypoint.sh`` were older;
  * 7 extensions were older, and ``extensions/board/index.ts`` in the stage had a
    broken ``join(PI_ROOT)`` self-reference.

Usage
-----
    python bin/stage_sync.py            # dry run, prints what would change
    python bin/stage_sync.py --apply    # copy source -> stage (LF line endings)
    python bin/stage_sync.py --json

Exit codes: 0 = in sync (or applied), 1 = drift with no --apply.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STAGE = os.path.join(ROOT, "dist", "agent-image", "stage")
SUBS = ("bin", "extensions", "framework", "agents", "prompts", "worker-extensions")
SKIP_REL_FILES = {"bin/pi", "bin/pi.cmd", "bin/pi-launcher.js"}
SKIP_REL_PREFIXES = ("extensions/team-pool/",)
# Image-only files live in dist/agent-image/extra/ and are copied into the stage by
# make_bundle.py; they have no source-tree counterpart, so drift must be checked here.
EXTRA = os.path.join(ROOT, "dist", "agent-image", "extra")
EXTRA_SKIP = {"README-IMAGE.md", "submissions.jsonl"}
# Root-level files that make_bundle copies into the stage (docs drift is silent otherwise)
ROOT_FILES = ("AGENTS.md", "PLAYBOOK.md", "RUNBOOK.md", "settings.json", "models.json",
              "VERSION", "keybindings.json")
SKIP_DIRS = {"__pycache__", "node_modules", ".git", "teams", "sessions", "logs", "runs"}
EXTS = (".py", ".ts", ".js", ".sh", ".md", ".json")


def norm(path: str, image_paths: bool = False) -> bytes:
    with open(path, "rb") as fh:
        data = fh.read().replace(b"\r\n", b"\n")
    if image_paths:
        data = data.replace(b"/opt/pi/", b"/opt/agent/").replace(b"/opt/pi", b"/opt/agent")
    return data


def walk(sub: str):
    base = os.path.join(ROOT, sub)
    if not os.path.isdir(base):
        return
    for dp, dn, fn in os.walk(base):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            if not f.endswith(EXTS):
                continue
            p = os.path.join(dp, f)
            rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
            if rel in SKIP_REL_FILES or rel.startswith(SKIP_REL_PREFIXES):
                continue
            yield rel, p


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="copy source -> stage")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    if not os.path.isdir(STAGE):
        print("no stage dir: %s" % STAGE, file=sys.stderr)
        return 2

    drift, missing, extra = [], [], []
    for sub in SUBS:
        for rel, p in walk(sub):
            q = os.path.join(STAGE, rel)
            if not os.path.exists(q):
                missing.append(rel)
            elif norm(p) != norm(q):
                drift.append(rel)
    # root-level docs/config that make_bundle copies into the stage
    for rel in ROOT_FILES:
        p = os.path.join(ROOT, rel)
        q = os.path.join(STAGE, rel)
        if not os.path.exists(p):
            continue
        if not os.path.exists(q):
            missing.append(rel)
        elif norm(p, image_paths=rel.endswith(".md")) != norm(q):
            drift.append(rel)

    # stage-only extras: compare extra/<rel> with stage/<rel>
    if os.path.isdir(EXTRA):
        for dp, dn, fn in os.walk(EXTRA):
            dn[:] = [d for d in dn if d not in SKIP_DIRS]
            for f in fn:
                if f in EXTRA_SKIP or not f.endswith(EXTS):
                    continue
                p = os.path.join(dp, f)
                rel = os.path.relpath(p, EXTRA)
                q = os.path.join(STAGE, rel)
                if not os.path.exists(q):
                    missing.append(rel)
                elif norm(p) != norm(q):
                    drift.append(rel)

    # stage-only files: leftovers from older source layouts
    for sub in SUBS:
        sbase = os.path.join(STAGE, sub)
        if not os.path.isdir(sbase):
            continue
        for dp, dn, fn in os.walk(sbase):
            dn[:] = [d for d in dn if d not in SKIP_DIRS]
            for f in fn:
                if not f.endswith(EXTS):
                    continue
                q = os.path.join(dp, f)
                rel = os.path.relpath(q, STAGE)
                if os.path.exists(os.path.join(ROOT, rel)):
                    continue
                if os.path.isdir(EXTRA) and os.path.exists(os.path.join(EXTRA, rel)):
                    continue  # image-only file tracked under extra/
                extra.append(rel)

    out = {"stage": STAGE, "drift": drift, "missing": missing, "extra": extra,
           "applied": a.apply}
    if a.json:
        print(json.dumps(out, ensure_ascii=False, indent=1))
    else:
        print("stage: %s" % STAGE)
        print("drifted: %d" % len(drift))
        for rel in drift:
            print("  ~ %s" % rel)
        print("missing in stage: %d" % len(missing))
        for rel in missing:
            print("  + %s" % rel)
        print("stage-only (source gone): %d" % len(extra))
        for rel in extra:
            print("  - %s" % rel)

    if a.apply:
        os.makedirs(STAGE, exist_ok=True)
        for rel in drift + missing:
            src = os.path.join(ROOT, rel)
            if not os.path.exists(src):
                src = os.path.join(EXTRA, rel)   # image-only file under extra/
            dst = os.path.join(STAGE, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src, "rb") as fh:
                data = fh.read().replace(b"\r\n", b"\n")
            with open(dst, "wb") as fh:
                fh.write(data)
            if rel.endswith(".sh"):
                try:
                    os.chmod(dst, 0o755)
                except OSError:
                    pass
        print("\napplied: %d file(s) copied source -> stage" % (len(drift) + len(missing)))
        return 0

    return 0 if not (drift or missing) else 1


if __name__ == "__main__":
    raise SystemExit(main())
