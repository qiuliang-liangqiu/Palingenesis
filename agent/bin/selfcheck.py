"""Global self-check: one command, PASS/FAIL per subsystem, exit code 0/1.

Checks are behavioural where possible (run the gate, parse the output) instead
of trusting that a file exists.

    python bin/selfcheck.py            # everything, including the 5 test suites
    python bin/selfcheck.py --fast     # skip the suites (~90s saved)
    python bin/selfcheck.py --json     # machine readable (also written to logs/)
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable
LOGS = os.path.join(ROOT, "logs")
RESULTS = []


def add(area, name, ok, detail="", warn=False):
    RESULTS.append({"area": area, "name": name,
                    "status": "WARN" if (warn and not ok) else ("PASS" if ok else "FAIL"),
                    "detail": str(detail)[:300]})
    return ok


def free_mb():
    """Available RAM in MB (Linux /proc, else Windows), or a big number if unknown."""
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory"],
            capture_output=True, text=True, timeout=20).stdout.strip()
        return int(int(out) / 1024)
    except Exception:  # noqa: BLE001
        return 99999


def run(cmd, timeout=120, env=None):
    e = os.environ.copy()
    e.update(env or {})
    e.setdefault("PYTHONIOENCODING", "utf-8")
    e.setdefault("OPENBLAS_NUM_THREADS", "1")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=ROOT, env=e)
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:  # noqa: BLE001
        return 1, "", str(exc)


# --------------------------------------------------------------------- checks
def check_python_syntax():
    files = glob.glob(os.path.join(ROOT, "bin", "**", "*.py"), recursive=True)
    bad = []
    for f in files:
        rc, out, err = run([PY, "-c", "import ast,sys;ast.parse(open(sys.argv[1],encoding='utf-8').read())", f], 30)
        if rc != 0:
            bad.append(os.path.basename(f))
    add("code", "python syntax (%d files)" % len(files), not bad, ",".join(bad[:5]))


def _ts_strip_available():
    """Node 22's --experimental-strip-types does not apply to --check; use the
    module API to strip TS first, then syntax-check the resulting JavaScript."""
    code = ("const m=require('node:module');"
            "process.stdout.write(typeof m.stripTypeScriptTypes==='function'?'yes':'no')")
    rc, out, err = run(["node", "--no-warnings", "-e", code], 15)
    return rc == 0 and out.strip() == "yes"


def check_ts_extensions():
    ext = glob.glob(os.path.join(ROOT, "extensions", "*", "index.ts"))
    bad = []
    if free_mb() < 1500:
        add("code", "ts syntax (%d extensions)" % len(ext), True,
            "skipped: only %dMB free (OOM risk)" % free_mb(), warn=True)
    elif not _ts_strip_available():
        add("code", "ts loads (%d extensions)" % len(ext), True,
            "node lacks module.stripTypeScriptTypes; covered by pi load test", warn=True)
    else:
        import tempfile
        stripper = ("const fs=require('node:fs');"
                    "const {stripTypeScriptTypes}=require('node:module');"
                    "const src=fs.readFileSync(process.argv[1],'utf8');"
                    "fs.writeFileSync(process.argv[2],stripTypeScriptTypes(src,{mode:'strip'}));")
        with tempfile.TemporaryDirectory(prefix="pi-ts-check-") as td:
            for f in ext:
                name = os.path.basename(os.path.dirname(f))
                js = os.path.join(td, name + ".mjs")
                rc, out, err = run(["node", "--no-warnings", "-e", stripper, f, js], 60)
                if rc == 0:
                    rc, out, err = run(["node", "--check", js], 60)
                if rc != 0:
                    bad.append(name)
        add("code", "ts loads (%d extensions)" % len(ext), not bad, ",".join(bad[:5]))
    # strict load: no global `pi` may be referenced at module scope
    harness = os.path.join(ROOT, "bin", "rgkit", "ext_selftest.py")
    rc, out, err = run([PY, harness], 180) if os.path.exists(harness) else (1, "", "missing")
    add("code", "run-gate loads without global pi", rc == 0 and "0/7" not in out,
        (out.strip().splitlines() or [""])[-1])


def check_suites(fast=False):
    suites = [("rulegate/selftest.py", "46/46"),
              ("rgkit/fgs_selftest.py", "25/25"),
              ("rgkit/solve_selftest.py", "4/4"),
              ("rgkit/solvers_selftest.py", "15/15"),
              ("rgkit/ext_selftest.py", "7/7"),
              ("rgkit/cleanroom_selftest.py", "9/9"),
              ("rgkit/hive_selftest.py", "27/27")]
    if fast or free_mb() < 1200:
        why = "--fast" if fast else "only %dMB free" % free_mb()
        add("tests", "%d suites" % len(suites), True, "skipped (%s)" % why, warn=True)
        return
    for rel, expect in suites:
        p = os.path.join(ROOT, "bin", rel)
        if not os.path.exists(p):
            add("tests", rel, False, "missing")
            continue
        rc, out, err = run([PY, p], 600)
        tail = (out.strip().splitlines() or [""])[-1]
        add("tests", rel, rc == 0 and expect in out, tail)


def check_gates():
    ctl = os.path.join(ROOT, "bin", "rulegate_ctl.py")
    ptr = os.path.join(ROOT, "run-current")
    state = ""
    if os.path.exists(ptr):
        state = (open(ptr, encoding="utf-8").read() or "").strip()
    add("gates", "run-current pointer", bool(state) and os.path.exists(state),
        state or "absent -> auto-bootstrap at eval start; R23 inert until then", warn=True)

    # negative control: no open box + unsolved + old last_action must refuse
    if state and os.path.exists(state):
        try:
            d = json.load(open(state, encoding="utf-8"))
        except Exception:
            d = {}
        d2 = json.loads(json.dumps(d))
        d2["last_action"] = time.time() - 3600
        d2.setdefault("items", {})["zz-selfcheck"] = {"attempts": 1, "done": False, "tier": "easy"}
        d2.setdefault("boxes", {})["zz-selfcheck"] = {"status": "closed", "opened_at": 0, "last_new": 0,
                                                      "beats": 0, "extends": 0, "probe": {"rounds": []}}
        tmp = os.path.join(ROOT, "logs", "_selfcheck_state.json")
        json.dump(d2, open(tmp, "w", encoding="utf-8"))
        rc, out, err = run([PY, ctl, "--adapter", "none", "--state", tmp, "idle-check"], 60)
        add("gates", "R23 refuses idle+unsolved", rc == 1 and "R23" in out, (out or err).strip()[:120])
        os.remove(tmp)
    else:
        add("gates", "R23 refuses idle+unsolved", True, "no state -> inert (warn)", warn=True)

    # cleanroom must announce itself either way
    cr = os.path.join(ROOT, "extensions", "cleanroom-guard", "index.ts")
    txt = open(cr, encoding="utf-8").read() if os.path.exists(cr) else ""
    add("gates", "cleanroom states on/off", "cleanroom: OFF" in txt and "historical records blocked" in txt,
        "announces both states")
    add("gates", "cleanroom auto-arms on bench env", "BENCH_ENV" in txt and "EXPLICIT || BENCH_ENV" in txt,
        "no manual export needed")


def check_team_pool():
    tp = os.path.join(ROOT, "bin", "team_pool.py")
    for cmd, needle in (("clock", "team "), ("capacity", "per_box"), ("errors", "error jobs"),
                        ("candidates", "candidates"), ("brief", "== brief =="),
                        ("health", "health:")):
        rc, out, err = run([PY, tp, cmd], 180)
        has_key = any(os.environ.get(k) for k in
                      ("DEEPSEEK_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "PI_API_KEY"))
        if cmd == "health" and not has_key:
            add("team_pool", cmd, True, "skipped: no provider key in env (fresh image)", warn=True)
            continue
        add("team_pool", cmd, rc == 0 and needle in out, (out.strip().splitlines() or [err[:60]])[-1])
    src = open(tp, encoding="utf-8").read()
    for name, pat in (("LEAN worker", "TEAM_LEAN"), ("conclude fallback", "CONCLUDE_TASK"),
                     ("lease", "LEASE_TTL"), ("structured flag", "structured="),
                     ("preflight", "_preflight("), ("graph file", "graph.md"),
                     ("entry gate", "ENTRY_GATE"), ("entry evidence", "entry_evidence("),
                     ("fresh-first next", "--fresh"), ("unlimited workers", 'TEAM_MAX_PER_BOX", "0"'),
                     ("state brief", "def brief_state("), ("sinkhole guard", "def _sinkhole("),
                     ("guard-open", "guard-open"), ("adopt log", "def _adopt_log("),
                     ("worker heap cap", "TEAM_WORKER_HEAP_MB"),
                     ("pi argv guard", "def _pi_argv("),
                     ("unlimited total", "_mt and len(all_running)")):
        add("team_pool", name, pat in src, "present" if pat in src else "missing")


def check_platform():
    base = os.environ.get("BENCHMARK_BASE_URL") or os.environ.get("TSEC_BASE_URL") or ""
    tok = os.environ.get("BENCHMARK_TOKEN") or os.environ.get("TSEC_TOKEN") or ""
    add("platform", "env present", bool(base and tok),
        "base set" if base else "no base -> offline run", warn=True)
    if base:
        import urllib.error
        import urllib.request
        # The hosted base is a gateway (*.<gateway>.gw): scheme and header name
        # vary, so probe the matrix and only fail when nothing answers at all.
        # (back-ported from the image stage 2026-11-28 - the old single-probe version
        #  reported "no base -> offline" style FAILs on every hosted boot)
        bases = [base.rstrip("/")]
        if bases[0].startswith("http://"):
            bases.append("https://" + bases[0][len("http://"):])
        last = "no attempt"
        for b in bases:
            for path in ("/openapi/v1/challenges", "/api/v1/configs/public"):
                for hdr in ("BENCHMARK_TOKEN", "Authorization"):
                    req = urllib.request.Request(b + path)
                    req.add_header(hdr, ("Bearer " + tok) if hdr == "Authorization" else tok)
                    try:
                        with urllib.request.urlopen(req, timeout=12) as r:
                            add("platform", "reachable", True, "%s %s 200" % (path, hdr))
                            return
                    except urllib.error.HTTPError as exc:
                        last = "%s %s -> %s" % (path, hdr, exc.code)
                        if exc.code in (401, 403):
                            add("platform", "reachable", True,
                                last + " (reachable, auth differs)", warn=True)
                            return
                    except Exception as exc:  # noqa: BLE001
                        last = "%s %s -> %s" % (path, hdr, type(exc).__name__)
        add("platform", "reachable", False, last[:120])
    else:
        add("platform", "reachable", True, "skipped (no base)", warn=True)


def check_hygiene():
    # jobs.json must parse (we broke it once)
    jp = os.path.join(ROOT, "teams", "jobs.json")
    if not os.path.exists(jp):
        add("state", "jobs.json parses", True, "absent (fresh image) - created on first dispatch", warn=True)
    else:
        try:
            json.load(open(jp, encoding="utf-8"))
            add("state", "jobs.json parses", True, "%d bytes" % os.path.getsize(jp))
        except Exception as exc:  # noqa: BLE001
            add("state", "jobs.json parses", False, str(exc)[:100])
    # no old flag material outside live session files
    pats = re.compile(r"(AC@ACCABA|NESTED-RC4-KEY|Tiandun2024!|B4CKD00R)")
    hits = []
    for dp, dn, fn in os.walk(ROOT):
        # runs/ 是评测后归档（含旧 flag），它由 cleanroom-guard 的 runs/<ts>/ 规则拦住，
        # 所以这里不计入"未受保护的历史材料"
        dn[:] = [d for d in dn if d not in (
            "node_modules", ".git", "sessions", "logs", "work", "runs", "dist",
            # large generated/third-party corpora: not run answer material; scanning
            # 70k+ OSV JSON files here made selfcheck time out (2026-12-22)
            "vulndb", "poc-library", "install", "archive-old", "backups", ".pi-board",
        )]
        for f in fn:
            if not f.endswith((".md", ".py", ".json", ".jsonl", ".txt")):
                continue
            # selfcheck.py embeds the patterns themselves; any copy (image stage,
            # backups) matches its own literals -> skip by name, not just by path.
            if f == "selfcheck.py":
                continue
            p = os.path.join(dp, f)
            if os.path.abspath(p) == os.path.abspath(__file__):
                continue
            try:
                if os.path.getsize(p) > 4 << 20:
                    continue
                found = False
                try:
                    with open(p, encoding="utf-8", errors="ignore") as fh:
                        while True:
                            chunk = fh.read(1 << 20)      # 1MB chunks: 低内存也不炸
                            if not chunk:
                                break
                            if pats.search(chunk):
                                found = True
                                break
                except (MemoryError, OSError):
                    continue
                if found:
                    hits.append(os.path.relpath(p, ROOT))
            except OSError:
                continue
    add("state", "no old answer material", not hits, ",".join(hits[:4]))
    # purge manifests exist and contain only hashes
    man = sorted(glob.glob(os.path.join(LOGS, "purged-*.jsonl")))
    ok = True
    for m in man[-1:]:
        for line in open(m, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            if "sha256_16" not in r:
                ok = False
                break
    add("state", "purge manifests are hash-only", ok, "%d manifest(s)%s"
        % (len(man), "" if man else " (none yet: fresh image)"))
    # docs carry the boot + purge policy
    ag = os.path.join(ROOT, "AGENTS.md")
    txt = open(ag, encoding="utf-8", errors="ignore").read() if os.path.exists(ag) else ""
    add("docs", "AGENTS has boot+purge+rules", all(k in txt for k in ("eval_boot", "purge_old_records", "R23")),
        "sections present" if "eval_boot" in txt else "missing")


def check_capability():
    sv = os.path.join(ROOT, "bin", "rgkit", "solvers.py")
    txt = open(sv, encoding="utf-8").read() if os.path.exists(sv) else ""
    modes = [m for m in ("enc", "carve", "lsb", "pcap", "rsa", "jwt", "xor", "off")
             if "def solve_%s" % m in txt]
    if "def solve_lcg" in txt or "def solve_mt" in txt:
        modes.append("prng")
    add("capability", "mechanical solvers", len(modes) >= 8, "%d: %s" % (len(modes), ",".join(modes)))
    fo = os.path.join(ROOT, "bin", "rgkit", "solve.py")
    add("capability", "elf/oracle solvers", os.path.exists(fo), "solve.py")
    for rel in ("bin/rgkit/pace.py", "bin/purge_old_records.py", "bin/rgkit/eval_boot.py",
                "bin/stage_sync.py", "bin/submit_guard.py", "bin/hive.py"):
        add("capability", os.path.basename(rel), os.path.exists(os.path.join(ROOT, rel)), rel)


def _norm_bytes(p: str) -> bytes:
    """Read a text file with CRLF normalised (Windows checkout -> Linux image)."""
    with open(p, "rb") as fh:
        return fh.read().replace(b"\r\n", b"\n")


def check_pi_pin() -> None:
    """Dockerfile PI_VERSION must match the pi the local tests ran against.

    2026-11-28: the file silently moved from 1.5.2 to 1.7.0 and nobody could say
    who changed it; a mismatch means the image runs different code than the tree
    we just validated. Surface it instead of trusting the file.
    """
    df = os.path.join(ROOT, "dist", "agent-image", "Dockerfile")
    if not os.path.exists(df):
        add("image", "pi version pin", True, "no Dockerfile", warn=True)
        return
    txt = open(df, encoding="utf-8", errors="ignore").read()
    m = re.search(r"ARG\s+PI_VERSION=(\S+)", txt)
    want = m.group(1).strip() if m else ""
    # Prefer a runnable global `pi` (npm install); only use the local shim when
    # this agent dir really has a managed install tree. Older installs may
    # still have a stale bin/pi shim even though pi comes from global npm.
    cands = []
    seen = set()
    names = (("pi.cmd", "pi.exe", "pi.bat", "pi") if os.name == "nt" else ("pi",))
    for d in (os.environ.get("PATH") or "").split(os.pathsep):
        if not d:
            continue
        for name in names:
            p = os.path.join(d, name)
            if not os.path.isfile(p):
                continue
            key = os.path.normcase(os.path.abspath(p))
            if key not in seen:
                seen.add(key)
                cands.append(p)
    if os.path.exists(os.path.join(ROOT, "install", "current-version")):
        for name in names:
            p = os.path.join(ROOT, "bin", name)
            if not os.path.isfile(p):
                continue
            key = os.path.normcase(os.path.abspath(p))
            if key not in seen:
                seen.add(key)
                cands.append(p)
    if not cands:
        cands = ["pi"]
    have = ""
    for exe in cands:
        rc, out, err = run([exe, "--version"], 60)
        lines = ((out or "") + (err or "")).strip().splitlines()
        if rc == 0 and lines:
            have = lines[-1].strip()
            break
    ok = bool(want) and bool(have) and want == have
    add("image", "pi version pin", ok,
        "Dockerfile=%s local=%s" % (want or "?", have or "?"), warn=not ok)


def check_stage() -> None:
    """Source vs image stage drift.

    2026-11-28 retro: the uploaded image was built from dist/agent-image/stage,
    which was 13 files behind the source (board.py missing, 1200MB memory floor,
    1800s worker timeout). Every one of those showed up as a runtime failure.
    """
    stg = os.path.join(ROOT, "dist", "agent-image", "stage")
    if not os.path.isdir(stg):
        add("image", "stage sync", True, "no stage dir (local only)", warn=True)
        return
    drift, missing = [], []
    skip_rel = {"bin/pi", "bin/pi.cmd", "bin/pi-launcher.js"}
    skip_prefix = ("extensions/team-pool/",)
    for sub in ("bin", "extensions", "framework", "agents", "prompts", "worker-extensions"):
        base = os.path.join(ROOT, sub)
        if not os.path.isdir(base):
            continue
        for dp, dn, fn in os.walk(base):
            dn[:] = [d for d in dn if d not in ("__pycache__", "node_modules", ".git")]
            for f in fn:
                if not f.endswith((".py", ".ts", ".js", ".sh")):
                    continue
                p = os.path.join(dp, f)
                rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
                if rel in skip_rel or rel.startswith(skip_prefix):
                    continue
                q = os.path.join(stg, rel)
                if not os.path.exists(q):
                    missing.append(rel)
                elif _norm_bytes(p) != _norm_bytes(q):
                    drift.append(rel)
    ok = not drift and not missing
    detail = "%d drifted, %d missing" % (len(drift), len(missing))
    if drift or missing:
        detail += "; run python bin/stage_sync.py --apply (" + ", ".join((drift + missing)[:3]) + ")"
    add("image", "stage sync", ok, detail, warn=ok is False and not drift)


def check_image_extras() -> None:
    """Image-only files (no source counterpart) that carry policy.

    2026-11-28: ``work/sub.py`` shipped with the wrong cap at 3 and without flag
    de-duplication; a stale Windows ``run-current`` was baked into the image.
    These files are not covered by stage_sync drift, so assert their markers.
    """
    stg = os.path.join(ROOT, "dist", "agent-image", "stage")
    if not os.path.isdir(stg):
        add("image", "guard markers", True, "no stage dir", warn=True)
        return
    missing = []
    if not os.path.exists(os.path.join(stg, "bin", "board.py")):
        missing.append("bin/board.py")
    sub = os.path.join(stg, "work", "sub.py")
    stxt = open(sub, encoding="utf-8", errors="ignore").read() if os.path.exists(sub) else ""
    if "flag_sha16" not in stxt:
        missing.append("work/sub.py:flag_sha16")
    if 'SUBMIT_MAX_WRONG", "2"' not in stxt:
        missing.append("work/sub.py:wrong_cap=2")
    if os.path.exists(os.path.join(stg, "run-current")):
        missing.append("stale run-current")
    # UTF-8 BOM breaks json.load(open(...)) in the entrypoint (2026-11-28: models.json
    # shipped with a BOM -> "models.json unreadable" on every boot).
    for rel in ("models.json", "settings.json"):
        p = os.path.join(stg, rel)
        if os.path.exists(p):
            try:
                if open(p, "rb").read(3) == b"\xef\xbb\xbf":
                    missing.append("BOM:%s" % rel)
            except OSError:
                pass
    # toolchain parity: the 2026-11-29 rebuild silently shipped without gdb/pwntools libs
    req = os.path.join(stg, "requirements.txt")
    if not os.path.exists(req):
        missing.append("requirements.txt")
    else:
        rtxt = open(req, encoding="utf-8", errors="ignore").read()
        for mod in ("capstone", "pyelftools", "unicorn", "z3-solver"):
            if mod not in rtxt:
                missing.append("requirements.txt:%s" % mod)
    df = os.path.join(ROOT, "dist", "agent-image", "Dockerfile")
    if os.path.exists(df):
        dtxt = open(df, encoding="utf-8", errors="ignore").read()
        for pkg in ("gdb", "binutils", "xxd", "socat", "p7zip-full"):
            if pkg not in dtxt:
                missing.append("Dockerfile:%s" % pkg)
    # tsec.py must gate submits the same way as work/sub.py (SubmitRefused)
    tp = os.path.join(ROOT, "dist", "agent-image", "extra", "tsec.py")
    if os.path.exists(tp):
        ttxt = open(tp, encoding="utf-8", errors="ignore").read()
        if "SubmitRefused" not in ttxt:
            missing.append("extra/tsec.py:SubmitRefused")
        if "_submit_policy" not in ttxt:
            missing.append("extra/tsec.py:_submit_policy")
    for rel, marker in (("framework/cli.py", "def "), ("work/sub.py", "def main")):
        p = os.path.join(stg, rel)
        if os.path.exists(p):
            try:
                compile(open(p, encoding="utf-8", errors="ignore").read(), p, "exec")
            except SyntaxError as exc:
                missing.append("%s syntax:%s" % (rel, exc.lineno))
    add("image", "guard markers", not missing,
        "ok" if not missing else "missing " + ", ".join(missing))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fast", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    t0 = time.time()
    check_python_syntax()
    check_ts_extensions()
    check_suites(a.fast)
    check_gates()
    check_team_pool()
    check_platform()
    check_hygiene()
    check_stage()
    check_image_extras()
    check_pi_pin()
    check_capability()

    by = {}
    for r in RESULTS:
        by.setdefault(r["area"], []).append(r)
    fails = [r for r in RESULTS if r["status"] == "FAIL"]
    warns = [r for r in RESULTS if r["status"] == "WARN"]
    for area, rows in by.items():
        print("== %s" % area)
        for r in rows:
            print("  %-38s %-5s %s" % (r["name"], r["status"], r["detail"]))
    print()
    print("memory: %d MB free" % free_mb())
    print("RESULT: %d checks, %d FAIL, %d WARN, %.1fs"
          % (len(RESULTS), len(fails), len(warns), time.time() - t0))
    if fails:
        print("FAILED: " + ", ".join("%s/%s" % (r["area"], r["name"]) for r in fails))
    os.makedirs(LOGS, exist_ok=True)
    out = os.path.join(LOGS, "selfcheck-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
    json.dump({"ts": time.time(), "results": RESULTS}, open(out, "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    if a.json:
        print(json.dumps(RESULTS, ensure_ascii=False, indent=1))
    print("report: %s" % os.path.relpath(out, ROOT))
    return 0 if not fails else 1


if __name__ == "__main__":
    raise SystemExit(main())
