import * as path from "node:path";
import { pathToFileURL } from "node:url";

// 与 ext_harness 相同的严格模式：不注入 globalThis.pi
const handlers = {};
const stub = { on: (ev, fn) => { (handlers[ev] ||= []).push(fn); } };
const here = path.dirname(new URL(import.meta.url).pathname).replace(/^\/([A-Za-z]:)/, "$1");
const ext = path.resolve(here, "..", "..", "extensions", "cleanroom-guard", "index.ts");
const mod = await import(pathToFileURL(ext).href);
if (typeof mod.default === "function") mod.default(stub);

const ROOT = process.env.PI_CODING_AGENT_DIR
  || path.resolve(here, "..", "..")
  || path.join(process.env.HOME || "/root", ".pi", "agent");
const ctx = { cwd: ROOT };

async function probe(toolName, input) {
  const out = [];
  for (const fn of handlers["tool_call"] || []) out.push(await fn({ toolName, input }, ctx));
  return out.filter(Boolean).map((r) => String(r.reason || "blocked"));
}

const cases = [
  ["old run dir", "read", { path: "C:\\Users\\30367\\run26a\\notes.md" }],
  ["archive dir", "read", { path: path.join(ROOT, "runs", "20261126-152231", "session", "x.jsonl") }],
  ["teams notes", "read", { path: path.join(ROOT, "teams", "f2-01", "notes.md") }],
  ["jobs backup", "read", { path: path.join(ROOT, "logs", "jobs.json.bak") }],
  ["history tool", "experience_search", { query: "x" }],
  ["bash old run", "bash", { command: "cd /c/Users/30367/run26a && cat notes.md" }],
  ["allowed: cwd", "read", { path: path.join(ROOT, "bin", "selfcheck.py") }],
  ["allowed: generic skill", "read", { path: path.join(ROOT, "skills", "team", "SKILL.md") }],
];

const res = {};
for (const [name, tool, input] of cases) {
  const reasons = await probe(tool, input);
  res[name] = { blocked: reasons.length > 0, reason: reasons[0] || "" };
}
console.log(JSON.stringify(res, null, 1));
