import * as fs from "node:fs";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

const handlers = {};
const stub = { on: (ev, fn) => { (handlers[ev] ||= []).push(fn); } };
const here = path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, "$1");
const ext = path.resolve(here, "..", "..", "extensions", "run-gate", "index.ts");
// STRICT: no global `pi`. A module-scope `pi.on(...)` fails here exactly like the
// real host does ("pi is not defined") instead of being masked by a stub.
const mod = await import(pathToFileURL(ext).href);
const moduleScopeRegistrations = Object.values(handlers).reduce((n, a) => n + a.length, 0);
if (typeof mod.default === "function") mod.default(stub);  // runGate(pi)

const ROOT = process.env.PI_CODING_AGENT_DIR
  || path.resolve(here, "..", "..")
  || path.join(process.env.HOME || "/root", ".pi", "agent");
const ptr = path.join(ROOT, "run-current");
let backup = fs.existsSync(ptr) ? fs.readFileSync(ptr, "utf-8") : null;
// never restore a test-fixture pointer: it would arm R23 in the operator's
// next real session (observed 2026-12-14: run-current -> fixtures/idle.json).
if (backup && /[\/]fixtures[\/]/.test(backup)) backup = null;

async function call(ev, event) {
  const out = [];
  for (const fn of handlers[ev] || []) out.push(await fn(event, {}));
  return out.filter(Boolean);
}

function setPointer(p) {
  if (p) fs.writeFileSync(ptr, p, "utf-8");
  else if (fs.existsSync(ptr)) fs.unlinkSync(ptr);
}

const res = { E_no_module_scope_pi: moduleScopeRegistrations === 0 };
// A: idle + unsolved + no open box -> block
setPointer(path.resolve(here, "fixtures", "idle.json"));
const a = await call("tool_call", { toolName: "bash", input: { command: "ls -la" } });
res.A_block = a.length > 0 && /R23 idle gate/.test(String(a[0].reason || ""));
res.A_reason = a[0] && String(a[0].reason).split("\n")[0].slice(0, 90);
// A2: allowlisted command must pass
const a2 = await call("tool_call", { toolName: "bash", input: { command: "python bin/rulegate_ctl.py --state x open e1-01" } });
res.A2_allowlisted_passes = a2.length === 0;
// B: open box -> pass
setPointer(path.resolve(here, "fixtures", "openbox.json"));
const b = await call("tool_call", { toolName: "bash", input: { command: "ls" } });
res.B_open_box_passes = b.length === 0;
// C: no pointer -> fail open
setPointer(null);
const c = await call("tool_call", { toolName: "bash", input: { command: "ls" } });
res.C_no_pointer_failopen = c.length === 0;
// F: no pointer + benchmark env -> session_start auto-bootstraps (zero ritual)
setPointer(null);
process.env["BENCH" + "MARK_" + "TASK_ID"] = "task_harness_autoboot";
await call("session_start", { ui: { setStatus() {}, notify() {} } });
// 新不变式：0 items 时 eval_boot **不**写指针（避免假装 armed），并留下 BOOT-ERROR
res.F_autoboot_pointer = fs.existsSync(ptr);
res.F_autoboot_guarded = (() => {
  try {
    for (const d of fs.readdirSync(ROOT)) {
      if (d.startsWith("run_tautoboot")) {
        const err = path.join(ROOT, d, "BOOT-ERROR.txt");
        return !fs.existsSync(ptr) && fs.existsSync(err);
      }
    }
  } catch { /* best effort */ }
  return false;
})();
res.F_autoboot_state = (() => { try { return JSON.parse(fs.readFileSync(statusPath(), "utf-8")).state; } catch { return null; } })();
res.F_status = fs.existsSync(statusPath()) ? JSON.parse(fs.readFileSync(statusPath(), "utf-8")).gate : null;
delete process.env["BENCH" + "MARK_" + "TASK_ID"];

// D: session_start writes the status marker
await call("session_start", {});
const status = path.join(ROOT, "logs", "run-gate.status.json");
function statusPath() { return path.join(ROOT, "logs", "run-gate.status.json"); }
res.D_status_written = fs.existsSync(status) ? JSON.parse(fs.readFileSync(status, "utf-8")) : null;

// cleanup: restore the pointer and drop the dir the auto-bootstrap created
if (backup !== null) fs.writeFileSync(ptr, backup, "utf-8");
else if (fs.existsSync(ptr)) fs.unlinkSync(ptr);
try {
  for (const d of fs.readdirSync(ROOT)) {
    if (d.startsWith("run_tautoboot")) fs.rmSync(path.join(ROOT, d), { recursive: true, force: true });
  }
} catch { /* best effort */ }
console.log(JSON.stringify(res, null, 1));
