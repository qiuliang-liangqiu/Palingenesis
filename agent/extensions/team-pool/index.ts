

// Windows: "python" on PATH is often the Store stub (exits 49); probe candidates once.
function pickPython(explicit?: string): string {
	const cands: Array<string | undefined> = [
		explicit?.trim(),
		process.env.PI_PYTHON?.trim(),
		process.env.PYTHON?.trim(),
	];
	if (process.platform === "win32") {
		const local = process.env.LOCALAPPDATA;
		if (local) cands.push(local + "\\Python\\bin\\python.exe");
	}
	cands.push("python3", "python");
	for (const c of cands) {
		if (!c) continue;
		try {
			if (spawnSync(c, ["-c", "print(1)"], { timeout: 5000 }).status === 0) return c;
		} catch {
			/* next */
		}
	}
	return "python3";
}
/**
 * Local twin of the tbench image's team_dispatch/team_poll/team_cancel.
 * Tools call ~/.pi/agent/bin/team_pool.py (detached pi children, jobs.json).
 * tool_result watches start_challenge / curl start and calls `adopt`, which
 * schedules the 120s triage close or fans out recon+exploit+verifier.
 */
import { execFile, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import { promisify } from "node:util";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { Type } from "typebox";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const exec = promisify(execFile);
// image install root is /opt/agent; env may be absent in child processes -> also
// try the directory this extension lives in (<root>/extensions/team-pool).
const ROOT = (() => {
	const env = process.env.PI_CODING_AGENT_DIR?.trim();
	if (env) return env;
	const here = path.dirname(fileURLToPath(import.meta.url));
	const cands = [path.resolve(here, "..", ".."), path.join(os.homedir(), ".pi", "agent"), "/opt/agent"];
	for (const c of cands) {
		try {
			if (fs.existsSync(path.join(c, "bin"))) return c;
		} catch {
			/* keep looking */
		}
	}
	return cands[1];
})();
const PY = pickPython(process.env.PYTHON);
const POOL = path.join(ROOT, "bin", "team_pool.py");
const EXT_VERSION = "2026-11-20.3";
// 本会话 id（session_start 时从 ctx 取；扩展进程的 env 里通常没有 PI_SESSION_ID）。
// 传给 team_pool，让它写 teams/<code>/.owner，run_gate 据此只把关自己的箱。
let SID = process.env.PI_SESSION_ID || "";

async function pool(args: string[], timeout = 30000): Promise<string> {
  try {
    const env = SID ? { ...process.env, PI_SESSION_ID: SID } : undefined;
    const { stdout, stderr } = await exec(PY, [POOL, ...args], { timeout, windowsHide: true, env });
    return (stdout || stderr || "").trim();
  } catch (e: any) {
    // execFile's Error carries stderr separately; the SOLO MODE / refusal reason
    // lives there and must not be swallowed (a refused dispatch used to look OK).
    const err = [e?.stderr, e?.stdout, e?.message].filter(Boolean).join("\n").trim();
    return `team_pool error: ${err || e}`;
  }
}

function textOf(content: any): string {
  // Recursive on purpose: the hook passes [event.content, event.details, ...],
  // i.e. an array of arrays/objects. The old non-recursive version turned every
  // nested item into "" -> the blob had no container_addr -> parseStart returned
  // null -> adopt never ran (run 56516: 45 `tsec.py start`, 0 adopt.log lines).
  if (content == null) return "";
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.map(textOf).join("\n");
  if (typeof content === "object") {
    const t = (content as any).text;
    if (typeof t === "string") return t;
    try { return JSON.stringify(content); } catch { return ""; }
  }
  return String(content);
}

// Extracting the box code from a start command is fiddly: real invocations look
// like `cd /opt/agent && timeout 300 python -m framework.cli run d-01 --no-probe 2>&1 | tail -60`
// (env prefixes, `timeout`, pipes to tail). Split into shell segments, strip the
// prefixes, and require the segment to BEGIN with the launcher.
function startCode(cmd: string): string | null {
  for (const raw of cmd.split(/&&|\|\||;|\|/)) {
    let seg = raw.trim().replace(/^(?:[A-Z_][A-Z0-9_]*=\S+\s+)*/, "");
    seg = seg.replace(/^(?:sudo\s+)?(?:timeout\s+\S+\s+)?/, "");
    const m = /^python3?\s+(?:-m\s+)?(?:\S*\/)?(?:framework\.cli|tsec\.py|team_pool\.py)\s+(?:run|start)\s+([A-Za-z0-9][A-Za-z0-9_.-]{1,32})/.exec(seg);
    if (m) return m[1];
  }
  return null;
}

function parseStart(name: string, input: any, content: any): { code: string; addr: string } | null {
  const cmd = String(input?.command || "");
  // Only a real start call may adopt a box. Reading a log/notes/jobs.json that
  // merely contains `unique_code=...` and `container_addr` must not schedule a
  // close for some other box (old code matched any tool output).
  const isStartTool = name === "start_challenge" || name.endsWith("start_challenge");
  const isStartBash =
    name === "bash" &&
    /(?:^|[\s;&|])(curl|wget|python|python3|http)\b/.test(cmd) &&
    /openapi\/v1\/challenges\/start/.test(cmd) &&
    !/(?:^|[\s;&|])(cat|grep|rg|head|tail|less|sed)\b/.test(cmd);
  // 2026-11-30: the RUNBOOK tells the agent to start boxes with
  // `python -m framework.cli run <code>` / `python tsec.py start <code>`.
  // Neither contains the raw start URL, so adopt never fired and the whole
  // multi-agent layer stayed dead (run 56092: 64 min, 0 workers).
  // The RUNBOOK's start commands are usually piped (`... run d-01 2>&1 | tail -40`),
  // so a "no cat/tail anywhere" guard rejected every real start (run 56561: the
  // agent's own note was "work run command doesn't adopt, so open boxes not
  // tracked"). Require the pipeline to BEGIN with the launcher instead.
  const cliStart = name === "bash" ? startCode(cmd) : null;
  if (!isStartTool && !isStartBash && cliStart === null) return null;

  const blob = textOf(content) + "\n" + textOf(input) + "\n" + cmd;
  let code = input?.unique_code || input?.code || "";
  if (!code && cliStart) code = cliStart[1];
  if (!code) {
    const m = cmd.match(/unique_code=([A-Za-z0-9_.-]+)/) || blob.match(/unique_code=([A-Za-z0-9_.-]+)/);
    if (m) code = decodeURIComponent(m[1]);
  }
  const a =
    blob.match(/"container_addr"\s*:\s*"([^"]+)"/) ||
    blob.match(/"container_addr"\s*:\s*\[\s*"([^"]+)"/) ||
    blob.match(/container_addr["']?\s*[:=]\s*["']?([A-Za-z0-9_.:\-]+)/);
  if (!code || !a) return null;
  return { code, addr: a[1] };
}

export default function teamPool(pi: ExtensionAPI) {
  let lastPoll = 0;
  let clockCache = { t: 0, s: "" };

  async function getClock(): Promise<string> {
    if (Date.now() - clockCache.t < 2000) return clockCache.s;
    const s = await pool(["clock"], 5000);
    clockCache = { t: Date.now(), s };
    return s;
  }

  pi.on("session_start", async (_event: any, ctx: any) => {
    try {
      const id = ctx?.sessionManager?.getSessionId?.();
      if (typeof id === "string" && id.trim()) SID = id.trim();
    } catch {
      /* keep env fallback */
    }
    try {
      fs.mkdirSync(path.join(ROOT, "teams"), { recursive: true });
      const sid = SID || "unknown";
      fs.writeFileSync(
        path.join(ROOT, "teams", `.team-pool-ext-${sid}`),
        `${EXT_VERSION} ${sid} ${new Date().toISOString()}
`,
        "utf8",
      );
    } catch {
      /* best effort */
    }
    lastPoll = Date.now();
    await pool(["poll"], 120000);
    clockCache = { t: 0, s: "" };
  });

  pi.registerTool({
    name: "team_dispatch",
    label: "Team dispatch",
    description: "Start one detached lead/recon/exploit/verifier pi child for a box. Returns a job id. Prefer this over the batch subagent tool.",
    parameters: Type.Object({
      code: Type.String({ description: "challenge unique_code" }),
      agent: Type.String({ description: "lead | recon | exploit | verifier (lead = box manager, never attacks)" }),
      task: Type.String({ description: "task, incl. box address and files to read" }),
      timeout: Type.Optional(Type.Number({ description: "seconds; 0 = default 1800s (TEAM_JOB_TIMEOUT)" })),
    }),
    async execute(_id, p) {
      const out = await pool(["dispatch", p.code, p.agent, p.task, "--timeout", String(p.timeout ?? 0)]);
      // The main starts boxes via tsec.py/framework/curl, not team_pool. Track
      // the code+address from the task so the enforcer/reaper can see it without
      // dispatching a second set of workers.
      const addr = String(p.task).match(/((?:\d{1,3}\.){3}\d{1,3}(?::\d+)?)/)?.[1];
      if (addr) await pool(["track", p.code, addr]);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_track",
    label: "Team track",
    description: "Record a box started outside team_pool (tsec.py/framework/curl): code + address, no dispatch. Use when auto-adopt missed the start result.",
    parameters: Type.Object({
      code: Type.String({ description: "challenge unique_code" }),
      addr: Type.String({ description: "container_addr / host:port" }),
    }),
    async execute(_id, p) {
      const out = await pool(["track", p.code, p.addr]);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_poll",
    label: "Team poll",
    description: "Poll local team jobs and print statuses. Use wait=0 for an immediate snapshot.",
    parameters: Type.Object({ wait: Type.Optional(Type.Number({ description: "seconds to wait" })) }),
    async execute(_id, p) {
      const out = await pool(["poll", "--wait", String(p.wait ?? 0)], 120000);
      lastPoll = Date.now();
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_enforce",
    label: "Team enforce",
    description:
      "Run the local watchdog once. Dry-run by default; close=true acts. Rules: completed 10s, hard deadline, stall 900s, solved-hold 600s, close retry. Use --since to limit to boxes opened after an epoch.",
    parameters: Type.Object({
      close: Type.Optional(Type.Boolean({ description: "Actually close; default false (dry-run)" })),
      since: Type.Optional(Type.Number({ description: "Only boxes opened at/after this epoch (seconds)" })),
      includeNotes: Type.Optional(
        Type.Boolean({ description: "Also manage boxes with no opened_at, using notes.md mtime (opt-in)" }),
      ),
    }),
    async execute(_id, p) {
      const args = ["enforce"];
      if (p.close) args.push("--close");
      if (typeof p.since === "number") args.push("--since", String(p.since));
      if (p.includeNotes) args.push("--include-notes");
      const out = await pool(args, 120000);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_hold",
    label: "Team hold",
    description: "Protect one box from the local enforcer (writes teams/<code>/.hold). Use only with a concrete next move; unhold when done.",
    parameters: Type.Object({
      code: Type.String({ description: "challenge unique_code" }),
      reason: Type.Optional(Type.String({ description: "why it is held / next move" })),
    }),
    async execute(_id, p) {
      const out = await pool(["hold", p.code, p.reason || ""]);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_unhold",
    label: "Team unhold",
    description: "Remove the hold marker for one box.",
    parameters: Type.Object({ code: Type.String({ description: "challenge unique_code" }) }),
    async execute(_id, p) {
      const out = await pool(["unhold", p.code]);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_panic",
    label: "Team panic",
    description: "Close every box this local pool knows about (opened_at, not already closed/reaped). Uses the platform token; no dry-run.",
    parameters: Type.Object({}),
    async execute() {
      const out = await pool(["panic"], 120000);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_reconcile",
    label: "Team reconcile",
    description: "If the platform task is already finished (invalid_state), clear local stale opened markers without calling close. Live tasks are left untouched.",
    parameters: Type.Object({}),
    async execute() {
      const out = await pool(["reconcile"], 60000);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_cancel",
    label: "Team cancel",
    description: "Cancel one job id or all jobs for a code; kills the child tree.",
    parameters: Type.Object({ target: Type.Optional(Type.String()) }),
    async execute(_id, p) {
      const out = await pool(p.target ? ["cancel", p.target] : ["cancel"]);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.registerTool({
    name: "team_adopt",
    label: "Team adopt",
    description: "Register an already-started box. During triage it schedules the 120s close; otherwise it dispatches one box lead (TBENCH_AUTO_TEAM=lead, default), or 3 workers with =all.",
    parameters: Type.Object({ code: Type.String(), addr: Type.Optional(Type.String()) }),
    async execute(_id, p) {
      const out = await pool(["adopt", p.code, p.addr || ""]);
      clockCache = { t: 0, s: "" };
      return { content: [{ type: "text", text: out }], details: {} };
    },
  });

  pi.on("tool_result", async (event: any) => {
    const ev = parseStart(String(event.toolName || ""), event.input, [event.content, event.details, event.structuredContent]);
    if (ev) await pool(["adopt", ev.code, ev.addr]);
    // Reconcile dead supervisors periodically; doing it on every tool result
    // would spawn a Python + tasklist per call. 45s is enough to keep the
    // footer honest without touching latency.
    if (Date.now() - lastPoll > 45000) {
      lastPoll = Date.now();
      await pool(["poll"], 120000);
      clockCache = { t: 0, s: "" };
    }
    const clock = await getClock();
    if (!clock) return;
    // Suppress only the truly empty status line; keep CANDIDATE/STALL/RECON/ENF.
    if (clock.split("|", 1)[0].trim() === "team 0r/0d") return;
    const blocks = Array.isArray(event.content) ? event.content : [{ type: "text", text: textOf(event.content) }];
    return {
      content: [...blocks, { type: "text", text: `\n[${clock} | ext ${EXT_VERSION}]` }],
      // Replacing content without structuredContent drops it (pi docs).
      details: event.details,
      structuredContent: event.structuredContent,
    };
  });
}
