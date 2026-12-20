#!/usr/bin/env python3
"""Search the offline Nuclei template library by product / vendor / CVE keyword.

Works fully offline.  Uses ripgrep when available and falls back to a bounded
Python scan.  Intended as the first stop after fingerprinting a target:

  python3 /opt/agent/bin/mech/tpl_search.py --q "weaver ecology"
  python3 /opt/agent/bin/mech/tpl_search.py --q "CVE-2024-27348"
  python3 /opt/agent/bin/mech/tpl_search.py --q "泛微 OA"

Outputs matching template paths and ready-to-copy nuclei commands.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT_CANDIDATES = [
    os.environ.get("TBENCH_POC_ROOT", ""),
    os.environ.get("PI_NUCLEI_TEMPLATES", ""),
    "/opt/nuclei-templates",
    "/opt/agent/poc-library/nuclei",
]


def find_root(explicit: str = "") -> Path | None:
    if explicit:
        p = Path(explicit)
        return p if p.is_dir() else None
    rel = Path(__file__).resolve().parents[2] / "poc-library" / "nuclei"
    for cand in [*ROOT_CANDIDATES, str(rel)]:
        if cand and Path(cand).is_dir():
            return Path(cand)
    return None


def tokenize(q: str) -> list[str]:
    # Keep CVE ids / hyphenated names, split whitespace; also split CJK phrases
    # by whitespace only (Chinese vendor/product names usually have no spaces).
    return [t.strip().lower() for t in re.split(r"\s+", q.strip()) if t.strip()]


def rank_and_format(
    root: Path,
    rels: list[str],
    tokens: list[str],
    limit: int,
    hints: dict[str, str] | None = None,
) -> list[str]:
    hints = hints or {}
    scored = []
    for rel in set(rels):
        low = rel.lower()
        score = sum(3 for t in tokens if t in low)
        content_hit = hints.get(rel, "")
        if content_hit:
            score += 1 + sum(1 for t in tokens if t in content_hit.lower())
        scored.append((score, len(rel), rel))
    scored.sort(key=lambda x: (-x[0], x[1], x[2]))
    lines = []
    for _score, _ln, rel in scored[: max(1, limit)]:
        full = root / rel
        lines.append(f"- {rel}")
        if hints.get(rel):
            snippet = hints[rel].strip().replace("\n", " ")[:180]
            if snippet:
                lines.append(f"  match: {snippet}")
        lines.append(f"  nuclei: nuclei -duc -silent -pt http -u <url> -t {full}")
    return lines


def list_template_paths(root: Path) -> list[str]:
    """Fast path listing via rg --files (cached in /tmp; fallback os.walk)."""
    key = hashlib.sha1(str(root.resolve()).encode("utf-8", "replace")).hexdigest()[:12]
    cache = Path(tempfile.gettempdir()) / f"tpl_search_paths_{key}.txt"
    try:
        if cache.is_file() and cache.stat().st_size > 0:
            rels = [ln.strip() for ln in cache.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            if rels:
                return rels
    except Exception:
        pass
    rg = shutil.which("rg")
    rels: list[str] = []
    if rg:
        try:
            pr = subprocess.run(
                [rg, "--files", "-g", "*.yaml", "-g", "*.yml", str(root)],
                capture_output=True, timeout=20,
            )
            if pr.returncode in (0, 1):
                for line in (pr.stdout or b"").decode("utf-8", "replace").splitlines():
                    p = line.strip()
                    if not p:
                        continue
                    try:
                        rels.append(os.path.relpath(p, str(root)).replace(os.sep, "/"))
                    except Exception:
                        pass
                if rels:
                    try:
                        cache.write_text("\n".join(rels) + "\n", encoding="utf-8")
                    except Exception:
                        pass
                    return rels
        except Exception:
            pass
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if not d.startswith(".")]
        for name in fn:
            if name.lower().endswith((".yaml", ".yml")):
                try:
                    rels.append(str((Path(dp) / name).relative_to(root)).replace(os.sep, "/"))
                except Exception:
                    pass
    return rels


def search_rg(root: Path, tokens: list[str], limit: int) -> tuple[list[str], dict[str, str], str]:
    rg = shutil.which("rg")
    if not rg:
        return [], {}, "fallback"
    hints: dict[str, str] = {}
    cmd = [rg, "-l", "-i", "-F", "--glob", "*.yaml", "--glob", "*.yml"]
    for t in tokens:
        cmd += ["-e", t]
    cmd.append(str(root))
    try:
        pr = subprocess.run(cmd, capture_output=True, timeout=25)
    except subprocess.TimeoutExpired:
        return [], {}, "timeout"
    except Exception:
        return [], {}, "fallback"
    if pr.returncode not in (0, 1):
        return [], {}, "fallback"
    rels = []
    root_s = str(root)
    for line in (pr.stdout or b"").decode("utf-8", "replace").splitlines():
        p = line.strip()
        if not p:
            continue
        try:
            rel = os.path.relpath(p, root_s).replace(os.sep, "/")
        except Exception:
            continue
        rels.append(rel)
        try:
            text = Path(p).read_text(encoding="utf-8", errors="ignore")
            for ln in text.splitlines():
                low = ln.lower()
                if any(t in low for t in tokens):
                    hints[rel] = ln
                    break
        except Exception:
            pass
    return rels, hints, "rg"


def fallback_scan(root: Path, tokens: list[str], limit: int) -> tuple[list[str], dict[str, str]]:
    hits: list[str] = []
    hints: dict[str, str] = {}
    scanned = 0
    t0 = time.time()
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if not d.startswith(".")]
        for name in fn:
            if not name.lower().endswith((".yaml", ".yml")):
                continue
            p = Path(dp) / name
            try:
                rel = str(p.relative_to(root)).replace(os.sep, "/")
            except Exception:
                continue
            low = rel.lower()
            if any(t in low for t in tokens):
                hits.append(rel)
                continue
            # Content scan is bounded so a broad query cannot hang the worker.
            scanned += 1
            if scanned > 30000 or time.time() - t0 > 12:
                continue
            try:
                if p.stat().st_size > 2 * 1024 * 1024:
                    continue
                text = p.read_text(encoding="utf-8", errors="ignore")
                for ln in text.splitlines():
                    lowln = ln.lower()
                    if any(t in lowln for t in tokens):
                        hits.append(rel)
                        hints[rel] = ln
                        break
            except Exception:
                continue
            if len(hits) >= max(500, limit * 30):
                break
    return hits, hints


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Search offline nuclei templates by keyword.")
    ap.add_argument("--q", required=True, help="product / vendor / CVE / Chinese alias keywords")
    ap.add_argument("--limit", type=int, default=12)
    ap.add_argument("--root", default="", help="override template root")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    root = find_root(a.root)
    if not root:
        print("tpl_search: template root not found (set TBENCH_POC_ROOT or --root)", file=sys.stderr)
        return 2
    tokens = tokenize(a.q)
    if not tokens:
        print("tpl_search: empty query", file=sys.stderr)
        return 2
    all_paths = list_template_paths(root)
    path_hits = [rel for rel in all_paths if any(t in rel.lower() for t in tokens)]
    cve_like = any(re.match(r"^cve-\d{4}-\d+$", t) for t in tokens)
    content_hints: dict[str, str] = {}
    # Path matches are fast and usually sufficient for product/CVE filenames.
    # Only scan file contents when path matches are scarce (e.g. Chinese alias or
    # product mentioned inside YAML metadata).
    if path_hits and (cve_like or len(path_hits) >= max(3, min(a.limit, 10))):
        rels = path_hits
    else:
        crels, content_hints, method = search_rg(root, tokens, a.limit)
        if method == "fallback":
            crels, content_hints = fallback_scan(root, tokens, a.limit)
        elif method == "timeout":
            print("note: content scan timed out; showing path matches only (try a more specific product/CVE token)", file=sys.stderr)
        rels = path_hits + crels
    lines = rank_and_format(root, rels, tokens, a.limit, content_hints)
    if a.json:
        import json

        print(json.dumps({"root": str(root), "query": a.q, "count": len(set(rels)), "lines": lines}, ensure_ascii=False, indent=1))
        return 0
    print(f"root: {root}")
    print(f"query: {a.q} (tokens={tokens})  matches={len(set(rels))}  showing={min(len(lines), a.limit * 3)} lines")
    if not lines:
        print("no template match. Try: product alias / Chinese vendor name / CVE id, or `cve_fts.py query --q ...`; then grep /opt/nuclei-templates/extra if still missing.")
        return 1
    for ln in lines:
        print(ln)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
