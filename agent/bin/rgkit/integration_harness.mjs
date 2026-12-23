// Runtime smoke for feature-flag integration in the real tbench extension.
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const src = process.env.TBENCH_TEST_EXT;
const moduleRoot = process.env.TBENCH_NODE_MODULE_ROOT;
const mode = process.env.TBENCH_INTEGRATION_MODE || "legacy";
if (!src || !moduleRoot) {
  console.error("TBENCH_TEST_EXT and TBENCH_NODE_MODULE_ROOT required");
  process.exit(2);
}
const copyPath = path.join(moduleRoot, `__tbench_integration_test_${process.pid}.ts`);
fs.copyFileSync(src, copyPath);

let submitFetchCalls = 0;
let startFetchCalls = 0;
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  if (u.includes("/openapi/v1/challenges/start")) {
    startFetchCalls += 1;
    return { ok: true, status: 200, text: async () => JSON.stringify({ container_addr: ["10.0.0.1:9999"] }) };
  }
  if (u.includes("/openapi/v1/challenges/submit")) {
    submitFetchCalls += 1;
    return {
      ok: true, status: 200,
      text: async () => JSON.stringify({
        correct: true, duplicate: false, awarded: 100, matched_flag_index: 0,
        is_completed: false, remaining_flags: 1, flag_progress: "1/2", total_flag_count: 2,
        correct_flag_count: 1, flag_count: 2,
      }),
    };
  }
  if (u.includes("/openapi/v1/challenges")) {
    return { ok: true, status: 200, text: async () => JSON.stringify({ challenges: [] }) };
  }
  return { ok: false, status: 404, text: async () => JSON.stringify({ detail: "not found" }) };
};

try {
  const tools = {};
  const handlers = {};
  const stub = {
    registerTool(t) { if (t && t.name) tools[t.name] = t; },
    on(ev, fn) { (handlers[ev] ||= []).push(fn); },
    setStatus() {},
    notify() {},
  };
  const mod = await import(pathToFileURL(copyPath).href);
  if (typeof mod.default === "function") mod.default(stub);
  const out = { loaded: true, mode, tool_count: Object.keys(tools).length };
  const call = async (name, args) => {
    const t = tools[name];
    if (!t) throw new Error("missing tool " + name);
    return await t.execute("test-" + name, args, undefined, undefined, { executeTool: async () => ({}) });
  };
  const textOf = (r) => {
    try {
      const parts = r?.content || [];
      return parts.filter((x) => x?.type === "text").map((x) => x.text).join("\n");
    } catch { return String(r); }
  };

  if (tools.touch_challenge) {
    const r1 = await call("touch_challenge", {
      unique_code: "i-01",
      what: "new endpoint /admin returns status=200 length=123",
      kind: "endpoint", replay: "GET /admin", evidence: "HTTP 200 len=123",
    });
    out.touch_ok = !r1?.isError;
    out.touch_text = textOf(r1).slice(0, 200);
  }
  if (tools.plan_next) {
    const r2 = await call("plan_next", { unique_code: "i-01" });
    const txt = textOf(r2);
    out.plan_ok = !r2?.isError;
    out.plan_has_old_keys = txt.includes('"hypotheses"') && txt.includes('"goal"') && txt.includes('"work_items"');
    out.plan_text_len = txt.length;
  }
  if (mode === "trace_zero") {
    if (tools.start_challenge) {
      const rs = await call("start_challenge", { unique_code: "i-02" });
      out.start_ok = !rs?.isError && textOf(rs).includes("started i-02");
      out.start_text = textOf(rs).slice(0, 200);
    }
    if (tools.submit_flag) {
      const r = await call("submit_flag", {
        unique_code: "i-01", flag: "flag{<TEST_INTEGRATION_SECRET_123>}",
        evidence: "live GET /flag status=200 sha256:abc123",
      });
      out.submit_ok = !r?.isError && textOf(r).includes("CORRECT");
      out.submit_text = textOf(r).slice(0, 200);
    }
    if (tools.team_dispatch) {
      try {
        const r = await call("team_dispatch", { unique_code: "i-01", agent: "recon", task: "bounded noop check", timeout_s: 30 });
        out.dispatch_ok = !r?.isError;
      } catch { out.dispatch_ok = false; }
    }
    if (tools.team_poll) {
      try { const rp = await call("team_poll", { wait_s: 0 }); out.poll_ok = !rp?.isError; } catch { out.poll_ok = false; }
    }
  }
  if (mode === "enabled") {
    if (tools.submit_flag) {
      const flagWithEvidence = "flag{<TEST_INTEGRATION_SECRET_123>}";
      const r = await call("submit_flag", {
        unique_code: "i-01", flag: flagWithEvidence,
        evidence: "live GET /flag status=200 sha256:abc123",
      });
      out.submit_ok = !r?.isError && textOf(r).includes("CORRECT");
      out.submit_text = textOf(r).slice(0, 300);
      out.submit_fetch_after_ok = submitFetchCalls;
      const flagNoEvidence = "flag{<TEST_INTEGRATION_SECRET_456>}";
      const r2 = await call("submit_flag", { unique_code: "i-01", flag: flagNoEvidence });
      out.submit_reject_ok = Boolean(r2?.isError) && textOf(r2).includes("COMMIT POLICY REFUSED");
      out.submit_reject_text = textOf(r2).slice(0, 300);
      out.submit_fetch_after_reject = submitFetchCalls;
    }
    if (tools.start_challenge) {
      const r3 = await call("start_challenge", { unique_code: "i-02" });
      out.start_ok = !r3?.isError && textOf(r3).includes("started i-02");
      out.start_text = textOf(r3).slice(0, 300);
      out.start_fetch_calls = startFetchCalls;
    }
  }
  out.submit_fetch_calls = submitFetchCalls;
  out.start_fetch_calls_total = startFetchCalls;
  console.log(JSON.stringify(out));
} finally {
  try { fs.rmSync(copyPath, { force: true }); } catch { /* best effort */ }
}
