// Runtime smoke test for tbench Phase-0 telemetry.
// Imports a copy of the real extension from a directory whose parent has
// node_modules (so bare imports like `typebox` resolve), registers tools with a
// stub pi, and invokes local-only tools (touch_challenge / plan_next).
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const src = process.env.TBENCH_TEST_EXT;
const moduleRoot = process.env.TBENCH_NODE_MODULE_ROOT;
if (!src || !moduleRoot) {
  console.error("TBENCH_TEST_EXT and TBENCH_NODE_MODULE_ROOT are required");
  process.exit(2);
}
const copyPath = path.join(moduleRoot, `__tbench_telemetry_test_${process.pid}.ts`);
fs.copyFileSync(src, copyPath);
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
  const out = { loaded: true, tool_count: Object.keys(tools).length };
  const call = async (name, args) => {
    const t = tools[name];
    if (!t) throw new Error("missing tool " + name);
    return await t.execute("test-" + name, args, undefined, undefined, { executeTool: async () => ({}) });
  };
  if (tools.touch_challenge) {
    const r1 = await call("touch_challenge", {
      unique_code: "a-01",
      what: "new endpoint /admin returns status=200 length=123",
      kind: "endpoint",
      replay: "GET /admin",
      evidence: "HTTP 200 len=123",
    });
    out.touch_ok = !r1?.isError;
    out.touch_result = String(JSON.stringify(r1)).slice(0, 300);
  }
  if (tools.plan_next) {
    const r2 = await call("plan_next", { unique_code: "a-01" });
    out.plan_ok = !r2?.isError;
    out.plan_result_len = String(JSON.stringify(r2)).length;
  }
  console.log(JSON.stringify(out));
} finally {
  try { fs.rmSync(copyPath, { force: true }); } catch { /* best effort */ }
}
