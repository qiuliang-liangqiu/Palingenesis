#!/usr/bin/env python3
"""Offline checks for Phase-0 append-only telemetry (no model/platform calls)."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STAGE = ROOT if (ROOT / "extensions" / "tbench" / "index.ts").exists() else (ROOT / "dist" / "agent-image" / "stage")
TELEMETRY_PATH = ROOT / "bin" / "telemetry.py"
PASS = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASS
    if cond:
        PASS += 1
        print(f"PASS {name}")
    else:
        print(f"FAIL {name}" + (f" :: {detail}" if detail else ""))
        raise SystemExit(1)


def load_mod():
    spec = importlib.util.spec_from_file_location("telemetry_test", str(TELEMETRY_PATH))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    mod = load_mod()
    td = Path(tempfile.mkdtemp(prefix="telemetry_test_"))
    work = td / "work1"
    os.environ["TBENCH_WORK_DIR"] = str(work)
    os.environ["TBENCH_RUN_STARTED"] = "1798010000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_EVENT_TRACE"] = "1"
    (work / "teams" / "a-01").mkdir(parents=True, exist_ok=True)
    (work / "teams" / "a-01" / "BOOT.json").write_text(json.dumps({"boot_id": "boot-test-1"}), encoding="utf-8")

    ev = mod.append_event(
        "fact_appended",
        {
            "fact_id": "f-1", "status": "observed", "kind": "endpoint",
            "method": "GET /admin",
            "evidence_ref": "seen flag{<TEST_SECRET_123456>} on /admin",
            "password": "hunter2", "api_key": "abc123",
            "detail": "disallowed free text hunter2",
            "note": "Authorization: Bearer ABCDEFGH12345678",
        },
        challenge_id="a-01", actor="main", refs=["f-1"],
    )
    check("append returns event", isinstance(ev, dict) and str(ev.get("event_id", "")).startswith("evt-") and ev.get("event_seq") == 1)
    ev_file = work / "telemetry" / "events.jsonl"
    run_file = work / "telemetry" / "run.json"
    check("events + run metadata written", ev_file.exists() and run_file.exists())
    raw = ev_file.read_text(encoding="utf-8")
    check("no plaintext test flag/secret in file", "TEST_SECRET_123456" not in raw and "hunter2" not in raw and "ABCDEFGH12345678" not in raw)
    check("canary in allowed field redacted", "[REDACTED_FLAG]" in raw)
    check("disallowed payload fields dropped", '"password"' not in raw and '"note"' not in raw and '"detail"' not in raw and '"api_key"' not in raw)
    check("event has required envelope fields", all(k in ev for k in mod.REQUIRED_FIELDS))
    check("event has hash chain fields", ev.get("prev_event_hash") == mod.GENESIS_HASH and isinstance(ev.get("event_hash"), str) and len(ev["event_hash"]) == 64)
    check("boot_id resolved from BOOT.json", ev.get("boot_id") == "boot-test-1")
    run_info = json.loads(run_file.read_text(encoding="utf-8"))
    check("run.json has run_id/config_hash", bool(run_info.get("run_id")) and len(str(run_info.get("config_hash", ""))) == 64)
    check("run.json has effective config manifest", run_info.get("effective_config", {}).get("TBENCH_EVENT_TRACE") == "1" and run_info.get("config_sources", {}).get("TBENCH_EVENT_TRACE") == "environment" and "code_revision" in run_info and "image_digest" in run_info)
    check("checkpoint written on first event", (work / "telemetry" / "run-checkpoint.json").exists())

    ev2 = mod.append_event("vendor_event", {"x": 1}, challenge_id="a-01", actor="system")
    check("second event unique id + chain linkage", ev2 and ev2["event_id"] != ev["event_id"] and ev2["event_seq"] == 2 and ev2["prev_event_hash"] == ev["event_hash"] and ev2["payload"] == {})
    res = mod._validate_work(work, strict=True)
    check("strict validate clean chain/checkpoint", res.get("ok") is True and res.get("total") == 2 and res.get("checkpoint_ok") is True, str(res))

    # Default trace is OFF when env is unset; manifest still written on explicit ensure.
    os.environ.pop("TBENCH_EVENT_TRACE", None)
    check("TBENCH_EVENT_TRACE default disabled", mod.event_trace_enabled() is False)
    work_default = td / "work_default"
    os.environ["TBENCH_WORK_DIR"] = str(work_default)
    off_default = mod.append_event("fact_appended", {"fact_id": "x"}, challenge_id="a-01")
    check("default disabled writes no events", off_default is None and not (work_default / "telemetry" / "events.jsonl").exists())
    os.environ["TBENCH_CODE_REV"] = "rev-test"
    os.environ["TBENCH_IMAGE_DIGEST"] = "img-test"
    manifest = mod.ensure_run(work_default)
    mf = json.loads((work_default / "telemetry" / "run.json").read_text(encoding="utf-8"))
    check("trace=0 manifest records effective flags + revisions", mf.get("effective_config", {}).get("TBENCH_EVENT_TRACE") == "0" and mf.get("config_sources", {}).get("TBENCH_EVENT_TRACE") == "default" and mf.get("code_revision") == "rev-test" and mf.get("image_digest") == "img-test")
    os.environ["TBENCH_CODE_REV"] = ""
    os.environ["TBENCH_IMAGE_DIGEST"] = ""
    os.environ["TBENCH_WORK_DIR"] = str(work)
    os.environ["TBENCH_EVENT_TRACE"] = "1"

    # Hash-chain tamper / checkpoint deletion detection.
    work_tamper = td / "work_tamper"
    os.environ["TBENCH_WORK_DIR"] = str(work_tamper)
    mod.append_event("fact_appended", {"fact_id": "t1"}, challenge_id="a-01")
    mod.append_event("fact_appended", {"fact_id": "t2"}, challenge_id="a-01")
    tfile = work_tamper / "telemetry" / "events.jsonl"
    mod.append_event("fact_appended", {"fact_id": "t3"}, challenge_id="a-01")
    clean_t = mod._validate_work(work_tamper, strict=True)
    check("multi-event chain valid", clean_t.get("ok") is True and clean_t.get("total") == 3, str(clean_t))
    cp_path = work_tamper / "telemetry" / "run-checkpoint.json"
    cp_backup = cp_path.read_text(encoding="utf-8")
    cp_path.unlink()
    miss_cp = mod._validate_work(work_tamper, strict=True)
    check("missing checkpoint flagged", miss_cp.get("ok") is False and any(e.get("error") == "missing_checkpoint" for e in miss_cp.get("checkpoint_errors", [])), str(miss_cp)[:400])
    cp_path.write_text(cp_backup, encoding="utf-8")
    lines = tfile.read_text(encoding="utf-8").splitlines()
    ev0 = json.loads(lines[0]); ev0["payload"]["fact_id"] = "tampered"; lines[0] = json.dumps(ev0, ensure_ascii=False, separators=(",", ":"))
    tfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tam = mod._validate_work(work_tamper, strict=True)
    check("payload tamper breaks hash chain", tam.get("ok") is False and any(e.get("error") == "event_hash_mismatch" for e in tam.get("chain_errors", [])), str(tam)[:400])
    os.environ["TBENCH_WORK_DIR"] = str(work)
    check("allowlist excludes command/stdout fields", not ({"command", "stdout", "stderr", "prompt", "raw"} & mod.EVENT_PAYLOAD_ALLOWLIST.get("fact_appended", set())))

    # Disabled trace writes nothing.
    work_off = td / "work_off"
    os.environ["TBENCH_WORK_DIR"] = str(work_off)
    os.environ["TBENCH_EVENT_TRACE"] = "0"
    off = mod.append_event("fact_appended", {"x": 1}, challenge_id="a-01")
    check("disabled trace writes nothing", off is None and not (work_off / "telemetry").exists())
    os.environ["TBENCH_EVENT_TRACE"] = "1"

    # Corrupt line is detected, never silently swallowed.
    work_bad = td / "work_bad"
    os.environ["TBENCH_WORK_DIR"] = str(work_bad)
    mod.append_event("fact_appended", {"x": 1}, challenge_id="a-01")
    with (work_bad / "telemetry" / "events.jsonl").open("a", encoding="utf-8") as fh:
        fh.write("{not-json}\n")
    bad = mod._validate_work(work_bad, strict=True)
    check("corrupt line detected", bad.get("ok") is False and bad.get("bad_lines") == [2], str(bad))

    # Duplicate event_id is detected.
    work_dup = td / "work_dup"
    (work_dup / "telemetry").mkdir(parents=True, exist_ok=True)
    line = ev_file.read_text(encoding="utf-8").splitlines()[0] + "\n"
    (work_dup / "telemetry" / "events.jsonl").write_text(line + line, encoding="utf-8")
    dup = mod._validate_work(work_dup, strict=False)
    check("duplicate event id detected", dup.get("ok") is False and len(dup.get("duplicate_event_ids", [])) == 1, str(dup))

    # Missing required fields and raw sensitive pattern detection.
    work_missing = td / "work_missing"
    (work_missing / "telemetry").mkdir(parents=True, exist_ok=True)
    (work_missing / "telemetry" / "events.jsonl").write_text('{"event_type":"x"}\n', encoding="utf-8")
    miss = mod._validate_work(work_missing, strict=False)
    check("missing fields detected", miss.get("ok") is False and bool(miss.get("missing_required")))
    work_leak = td / "work_leak"
    (work_leak / "telemetry").mkdir(parents=True, exist_ok=True)
    leak_ev = {
        "schema_version": 1, "event_id": "evt-leak", "timestamp": "2026-12-23T00:00:00Z",
        "run_id": "run-x", "challenge_id": "a-01", "boot_id": "b", "actor": "main",
        "event_type": "fact_appended", "object_refs": [], "payload": {"x": "flag{<TEST_LEAK_123456>}"},
        "config_hash": "0" * 64,
    }
    (work_leak / "telemetry" / "events.jsonl").write_text(json.dumps(leak_ev) + "\n", encoding="utf-8")
    leak = mod._validate_work(work_leak, strict=True)
    check("raw flag pattern detected", leak.get("ok") is False and leak.get("sensitive_pattern_hits", 0) >= 1, str(leak))

    # CLI validate exit code on corrupt trace.
    os.environ["TBENCH_WORK_DIR"] = str(work_bad)
    p = subprocess.run([sys.executable, str(TELEMETRY_PATH), "validate", "--work", str(work_bad)],
                       capture_output=True, text=True, env=os.environ, timeout=20)
    check("CLI validate fails on corrupt trace", p.returncode == 1, p.stdout[:300])
    p2 = subprocess.run([sys.executable, str(TELEMETRY_PATH), "stats", "--work", str(work)],
                        capture_output=True, text=True, env=os.environ, timeout=20)
    check("CLI stats works", p2.returncode == 0 and "fact_appended" in p2.stdout, p2.stdout[:300])

    # Static wiring checks (actual extension source + adapter + clean2 parity).
    ts = (STAGE / "extensions" / "tbench" / "index.ts").read_text(encoding="utf-8")
    clean_path = ROOT / "dist" / "agent-image" / "clean2" / "tbench_tools.ts"
    if not clean_path.exists():
        clean_path = ROOT.parent / "clean2" / "tbench_tools.ts"
    clean_available = clean_path.exists()
    clean = clean_path.read_text(encoding="utf-8") if clean_available else ts
    adapter = (STAGE / "app" / "tbench_adapter.py").read_text(encoding="utf-8")
    for needle in [
        "function appendEvent(", "EVENT_TRACE", "TBENCH_EVENT_TRACE",
        "fact_appended", "coverage_updated", "work_item_created", "work_item_updated",
        "worker_spawned", "worker_completed", "worker_timeout",
        "challenge_started", "challenge_closed", "flag_candidate_created", "flag_submitted",
        "flagCandidateId", "TELEMETRY_PAYLOAD_ALLOWLIST", "telemetryEventHash",
        "TELEMETRY_CHECKPOINT", "telemetrySanitize", "REDACTED_FLAG",
    ]:
        check(f"stage tbench has {needle}", needle in ts)
        if clean_available:
            check(f"clean2 parity has {needle}", needle in clean)
    for needle in ["def emit_event(", "run_started", "challenge_closed", "append_event("]:
        check(f"adapter has {needle}", needle in adapter)
    check("telemetry module available in stage", (STAGE / "bin" / "telemetry.py").exists())

    # Runtime smoke: import the real extension with a stubbed pi and call local
    # tools (touch_challenge -> fact_appended; plan_next -> work_item_created).
    module_root = Path(os.environ.get("PI_NODE_MODULE_ROOT") or (ROOT / "install" / "releases" / "1.10.0"))
    harness = ROOT / "bin" / "rgkit" / "telemetry_harness.mjs"
    if (module_root / "node_modules" / "typebox").exists() and harness.exists():
        work_ts = td / "work_ts"
        (work_ts / "teams" / "a-01").mkdir(parents=True, exist_ok=True)
        (work_ts / "teams" / "a-01" / "BOOT.json").write_text(json.dumps({"boot_id": "boot-ts-1"}), encoding="utf-8")
        now = 1798012000.0
        state = {
            "owned": ["a-01"], "started": {"a-01": now}, "primitive_at": {"a-01": now},
            "flags": {}, "completed": {}, "submitted": {}, "correct": [], "score": 0,
            "catalog": {"a-01": {"unique_code": "a-01", "name": "TelemetryTest", "difficulty": "medium", "score": 500, "is_completed": False, "flag_total": 2}},
        }
        (work_ts / ".tbench-state.json").write_text(json.dumps(state), encoding="utf-8")
        env_ts = dict(os.environ)
        env_ts.update({
            "TBENCH_WORK_DIR": str(work_ts),
            "TBENCH_EVENT_TRACE": "1",
            "TBENCH_RUN_STARTED": "1798012000",
            "TBENCH_AUTO_TEAM": "all",
            "TBENCH_MAX_SECONDS": "3600",
            "TBENCH_ORCH_PY": sys.executable,
            "TBENCH_ORCH_BIN": str(ROOT / "bin" / "orchestrator.py"),
            "TBENCH_TEST_EXT": str(STAGE / "extensions" / "tbench" / "index.ts"),
            "TBENCH_NODE_MODULE_ROOT": str(module_root),
        })
        p_ts = subprocess.run(["node", "--experimental-strip-types", "--no-warnings", str(harness)],
                              capture_output=True, text=True, env=env_ts, timeout=60,
                              cwd=str(ROOT))
        ts_out = {}
        try:
            ts_out = json.loads((p_ts.stdout or "").strip().splitlines()[-1])
        except Exception:
            ts_out = {}
        check("runtime extension harness results", bool(ts_out.get("loaded")) and ts_out.get("touch_ok") is True and ts_out.get("plan_ok") is True, (p_ts.stdout or "")[-600:] + " " + (p_ts.stderr or "")[-600:])
        os.environ["TBENCH_WORK_DIR"] = str(work_ts)
        os.environ["TBENCH_RUN_STARTED"] = "1798012000"
        os.environ["TBENCH_AUTO_TEAM"] = "all"
        os.environ["TBENCH_MAX_SECONDS"] = "3600"
        ts_val = mod._validate_work(work_ts, strict=True)
        check("runtime trace validates clean", ts_val.get("ok") is True and ts_val.get("total", 0) >= 2, str(ts_val))
        types = ts_val.get("event_types", {})
        check("runtime fact_appended + work_item_created emitted", types.get("fact_appended", 0) >= 1 and types.get("work_item_created", 0) >= 1, str(types))
        run_ts = json.loads((work_ts / "telemetry" / "run.json").read_text(encoding="utf-8"))
        check("runtime event carries boot_id", "boot-ts-1" in (work_ts / "telemetry" / "events.jsonl").read_text(encoding="utf-8"))
        check("cross-language config hash matches", mod.config_hash() == run_ts.get("config_hash"), f"py={mod.config_hash()} ts={run_ts.get('config_hash')}")
    else:
        print("SKIP runtime extension harness (node_modules not found)")

    # Adapter helper loads stage/bin/telemetry.py and writes a valid event.
    work_adapter = td / "work_adapter"
    work_adapter.mkdir(parents=True, exist_ok=True)
    os.environ["TBENCH_WORK_DIR"] = str(work_adapter)
    os.environ["TBENCH_RUN_STARTED"] = "1798013000"
    os.environ["TBENCH_AUTO_TEAM"] = "all"
    os.environ["TBENCH_MAX_SECONDS"] = "3600"
    spec = importlib.util.spec_from_file_location("adapter_test", str(STAGE / "app" / "tbench_adapter.py"))
    adapter_mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(adapter_mod)
    adapter_mod.emit_event("run_started", {"test": True}, actor="adapter")
    av = mod._validate_work(work_adapter, strict=True)
    check("adapter emit_event writes valid trace", av.get("ok") is True and av.get("event_types", {}).get("run_started") == 1, str(av))

    # Telemetry failures must be swallowed (never crash solving).
    work_broken = td / "work_broken"
    (work_broken / "telemetry" / "events.jsonl").mkdir(parents=True, exist_ok=True)
    os.environ["TBENCH_WORK_DIR"] = str(work_broken)
    broken = mod.append_event("fact_appended", {"x": 1}, challenge_id="a-01")
    check("log failure swallowed", broken is None)

    print(f"{PASS}/{PASS} telemetry checks behaving")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
