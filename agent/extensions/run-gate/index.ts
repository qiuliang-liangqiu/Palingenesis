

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
 * run-gate: code-level "do not stop a full-auto run early" enforcement.
 *
 * The Python gate (`bin/run_gate.py`) owns the policy and the platform state.
 * This extension only turns the gate's exit code into a tool block:
 *   - `finish` / `finish_run` / `end_run` and direct finish endpoints;
 *   - `close_challenge` / `team_pool.py close|api_close` / `framework.cli close`.
 *
 * A partial multi-flag box cannot be closed until the gate sees a recorded
 * abandonment (fresh 3-line stall note / env-fail / TTY approval). A 0-flag box
 * is still closable by the normal stall gate. `RUN_GATE=off` and
 * `run_gate.py disarm` are the human escape hatches.
 */
import { execFile, spawnSync } from "node:child_process";
import { promisify } from "node:util";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const exec = promisify(execFile);
// Same root resolution as board/team-pool: env first, then this extension's own
// location (<root>/extensions/run-gate), then the historical default.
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
const GATE = path.join(ROOT, "bin", "run_gate.py");
const DISABLED = path.join(ROOT, "run_gate.disabled");

// 会话隔离：多个 pi 会话共用 teams/ 时，只把关本会话开的箱
// （team_pool 在 start/adopt/track 时写 teams/<code>/.owner）。
// 拿不到 session id 时不传 --session，行为与以前完全一致。
let SESSION_ID = "";
function sessionArgs(): string[] {
	return SESSION_ID ? ["--session", SESSION_ID] : [];
}

const POLICY = [
	"Run gate (code-enforced for full-auto benchmark runs):",
	"1. `finish` is blocked while any opened challenge is not is_completed / flags>=flag_total.",
	"2. Closing a box with partial flags is blocked unless `run_gate.py abandon` has fresh 3-line stall notes,",
	"   a recorded environment failure, or a one-shot TTY approval (`run_gate.py approve`).",
	"3. Allowed stops: 14-minute no-new-primitive stall gate, environment failure, triage 120s probe,",
	"   and instance-only submission approval (platform-guard).",
	"4. A human can disable the gate with RUN_GATE=off or `run_gate.py disarm`.",
].join("\n");

function gateOff(): boolean {
	const mode = (process.env.RUN_GATE || "").toLowerCase();
	return mode === "off" || mode === "0" || mode === "false" || mode === "no" || fs.existsSync(DISABLED);
}

function platformEnv(): Record<string, string> {
	// Make sure the Python gate can reach the platform even when the pi process
	// itself was started without BENCHMARK_* in its environment.
	try {
		const p = path.join(ROOT, "run24b", "creds.env");
		if (!fs.existsSync(p)) return {};
		const out: Record<string, string> = {};
		for (const line of fs.readFileSync(p, "utf8").split(/\r?\n/)) {
			if (!line || line.startsWith("#") || !line.includes("=")) continue;
			const i = line.indexOf("=");
			out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
		}
		return out;
	} catch {
		return {};
	}
}

async function gate(args: string[], timeout = 25000): Promise<{ rc: number; out: string }> {
	try {
		const { stdout, stderr } = await exec(PY, [GATE, ...sessionArgs(), ...args], {
			timeout,
			windowsHide: true,
			env: { ...process.env, ...platformEnv() },
		});
		return { rc: 0, out: String(stdout || stderr || "").trim() };
	} catch (e: any) {
		const rc = typeof e?.code === "number" ? e.code : 1;
		return { rc, out: String(e?.stdout || e?.stderr || e?.message || e).trim() };
	}
}

function commandSegments(cmd: string): string[] {
	return cmd
		.split(/[\n;|]+|&&|\|\|/)
		.map((s) => s.trim())
		.filter(Boolean);
}

function actionableSegments(cmd: string): string[] {
	// A prefix such as `cat /dev/null;` must not turn the real call into a
	// “read command” and bypass the finish/close gate.
	return commandSegments(cmd).filter(
		(s) => !/^(?:cat|grep|rg|head|tail|less|sed)\b/.test(s),
	);
}

function finishIntent(name: string, input: any): boolean {
	if (/^(?:mcp__[a-z0-9_]+__)?(?:finish|finish_run|end_run|finish_benchmark)$/i.test(name)) return true;
	if (name !== "bash") return false;
	const cmd = String(input?.command || "");
	return actionableSegments(cmd).some((s) =>
		/(?:openapi\/v1\/[^\s"']*(?:finish|end_run)|framework\.cli\s+finish|run_gate\.py\s+finish|tsec\.py\s+finish)/i.test(s),
	);
}

function closeTarget(name: string, input: any): string | null {
	if (/^(?:mcp__[a-z0-9_]+__)?close_challenge$/i.test(name)) {
		return String(input?.unique_code || input?.code || input?.challenge || input?.challenge_id || input?.challengeId || "");
	}
	if (name !== "bash") return null;
	const cmd = String(input?.command || "");
	const pats = [
		/openapi\/v1\/challenges\/close\?unique_code=([A-Za-z0-9_.-]+)/,
		/team_pool\.py\s+(?:api_)?close\s+["']?([A-Za-z0-9_.-]+)["']?/,
		/(?:-m\s+)?framework\.cli\s+close\s+["']?([A-Za-z0-9_.-]+)["']?/,
		/tsec\.py\s+close\s+["']?([A-Za-z0-9_.-]+)["']?/,
	];
	for (const seg of actionableSegments(cmd)) {
		for (const re of pats) {
			const m = seg.match(re);
			if (m) return decodeURIComponent(m[1]);
		}
	}
	return null;
}

function controlIntent(name: string, input: any): string | null {
	if (name === "team_panic") return "team_panic closes every box";
	if (name === "write" || name === "edit") {
		const p = String(input?.path || input?.file_path || "");
		if (/(?:^|[\\/])run_gate\.disabled$/.test(p)) return "writing run_gate.disabled";
		return null;
	}
	if (name !== "bash") return null;
	const cmd = String(input?.command || "");
	const segs = actionableSegments(cmd);
	if (segs.some((s) => /run_gate\.py\s+disarm\b/.test(s))) return "run_gate.py disarm";
	if (segs.some((s) => /run_gate\.py\s+approve\b/.test(s))) return "run_gate.py approve";
	if (segs.some((s) => /team_pool\.py\s+panic\b/.test(s))) return "team_pool.py panic";
	if (segs.some((s) => /(?:-m\s+)?framework\.cli\s+panic\b/.test(s))) return "framework.cli panic";
	if (
		segs.some((s) =>
			/run_gate\.disabled/.test(s) &&
			/(?:>>?|\btee\b|\brm\b|\bmv\b|\bcp\b|\btouch\b|\btruncate\b|\bSet-Content\b|\bOut-File\b)/.test(s),
		)
	)
		return "writing run_gate.disabled";
	return null;
}

export default function runGate(pi: ExtensionAPI) {
	let settleCount = 0;
	let settleWindow = 0;
	let lastSettle = 0;

	pi.on("session_start", async (_event: any, ctx: any) => {
		try {
			const id = ctx?.sessionManager?.getSessionId?.();
			if (typeof id === "string" && id.trim()) SESSION_ID = id.trim();
		} catch {
			// 拿不到就保持空：不限定会话，宁可多拦也不误放
		}
		// Fallback for callers that cannot pass --session (old extension code in a
		// long-running session): map this pi process pid -> session id, so
		// bin/run_gate.py can resolve it from os.getppid().
		// --- 零仪式自举：评测环境里没有指针就自己跑一次 eval_boot（幂等） ---
		let bootNote = "";
		if (!rulegateStateSafe()) {
			const ENV_TASK = ["BENCH", "MARK_", "TASK_ID"].join("");
			const ENV_TOK = ["BENCH", "MARK_", "TOKEN"].join("");
			const ENV_BASE = ["BENCH", "MARK_", "BASE_URL"].join("");
			const taskId = process.env[ENV_TASK] || process.env["TSEC_" + "TASK_ID"] || "";
			const bench = !!(taskId || process.env[ENV_TOK] || process.env["TSEC_" + "TOKEN"]
				|| process.env[ENV_BASE]);
			if (bench) {
				const boot = path.join(ROOT, "bin", "rgkit", "eval_boot.py");
				if (fs.existsSync(boot)) {
					const args = [boot];
					if (taskId) args.push("--task", taskId);
					try {
						await exec(PY, args, {
							timeout: 25000, windowsHide: true,
							env: { ...process.env, ...platformEnv() },
						});
						bootNote = "auto-bootstrapped";
					} catch (e: any) {
						bootNote = "auto-bootstrap failed";
					}
				}
			}
		}

		// --- 可见性：本会话是否加载了扩展 / R23 是否 armed（rgkit doctor 读） ---
		try {
			const LOG = path.join(ROOT, "logs");
			fs.mkdirSync(LOG, { recursive: true });
			const st = rulegateStateSafe();
			fs.writeFileSync(
				path.join(LOG, "run-gate.status.json"),
				JSON.stringify({
					ts: Date.now(),
					gate: gateOff() ? "off" : "armed",
					state: st,
					session: SESSION_ID || null,
					pointer: path.join(ROOT, "run-current"),
					version: "run-gate/2026-11-25",
				}, null, 2),
				"utf-8",
			);
		} catch {
			/* never break a session for a status file */
		}
		// 自报状态（页脚）：不需要任何人再跑 --verify
		try {
			const st2 = rulegateStateSafe();
			const label = gateOff()
				? "R23 off"
				: st2
					? "R23 armed " + path.basename(path.dirname(st2))
					: "R23 inert (no run)";
			ctx?.ui?.setStatus?.("run-gate", bootNote ? label + " [" + bootNote + "]" : label);
			if (bootNote) ctx?.ui?.notify?.("[run-gate] " + label + " (" + bootNote + ")", "info");
		} catch {
			/* status is best effort */
		}
		if (!SESSION_ID) return;
		try {
			const dir = path.join(ROOT, "teams", ".pi-pids");
			fs.mkdirSync(dir, { recursive: true });
			fs.writeFileSync(path.join(dir, String(process.pid)), SESSION_ID + "\n", "utf8");
		} catch {
			// best effort
		}
	});

	// The model can still end its turn with a question. This is the code-level
	// "do not stop to ask" part: while the gate reports unfinished work, force a
	// continuation with a concrete next action. Capped so a genuinely stuck run
	// cannot loop forever (the 14-minute stall gate still applies).
	pi.on("agent_before_settle", async (event: any) => {
		if (gateOff()) return;
		const now = Date.now();
		if (now - lastSettle < 30_000) return;
		if (now - settleWindow > 30 * 60 * 1000) {
			settleWindow = now;
			settleCount = 0;
		}
		if (settleCount >= 3) return;
		const r = await gate(["check", "--action", "finish"]);
		if (r.rc === 0) {
			settleCount = 0;
			return;
		}
		if (r.rc !== 1) return;
		settleCount += 1;
		lastSettle = now;
		const body = [
			`[run-gate] ${r.out}`,
			"Do not stop to ask the user. Continue with a concrete next move.",
			"If it has been 14+ minutes without a new primitive: write the three-line stall note, then",
			"`python ~/.pi/agent/bin/run_gate.py abandon --code <code> --stall --reason '...'` and switch boxes.",
		].join("\n");
		return {
			entries: [
				...(Array.isArray(event?.entries) ? event.entries : []),
				{ type: "custom_message", customType: "run-gate-continue", content: body, display: false },
			],
			continue: true,
		};
	});

	pi.on("tool_call", async (event: any) => {
		if (gateOff()) return;
		const name = String(event.toolName || "");
		const input = event.input ?? {};

		const ctl = controlIntent(name, input);
		if (ctl) {
			return {
				block: true,
				reason:
					`[run-gate] ${ctl} is a human-only takeover action while the run gate is armed. ` +
					"Run it in your own terminal (outside pi), or start pi with RUN_GATE=off.",
			};
		}

		if (finishIntent(name, input)) {
			const r = await gate(["check", "--action", "finish"]);
			if (r.rc === 1) {
				return { block: true, reason: `[run-gate] ${r.out}\n\n${POLICY}` };
			}
			return;
		}

		const code = closeTarget(name, input);
		if (code !== null) {
			const r = await gate(["check", "--action", "close", "--code", code]);
			if (r.rc === 1) {
				return { block: true, reason: `[run-gate] ${r.out}\n\n${POLICY}` };
			}
		}
	});

	pi.on("tool_call", async (event: any, ctx: any) => {
		try {
			const st3 = rulegateStateSafe();
			if (st3 && lastLabel !== st3) {
				lastLabel = st3;
				ctx?.ui?.setStatus?.("run-gate", "R23 armed " + path.basename(path.dirname(st3)));
			}
		} catch {
			/* best effort */
		}
		if (gateOff() || !rulegateStateSafe()) return;
		const name = String(event.toolName || "");
		if (!["bash", "write", "edit"].includes(name)) return;
		const input = event.input ?? {};
		const text = String(input.command || input.path || input.filePath || "");
		if (RU_IDLE_ALLOW.test(text)) return;
		const msg = await rulegateIdle();
		if (!msg) return;
		return {
			block: true,
			reason: `[run-gate/R23] ${msg}\n\n` +
				"你正在没有开箱的情况下继续折腾工具。先 `open <item>`（或 rotate/submit），" +
				"或者把 RULEGATE_STATE 清空后再做本地重构。",
		};
	});
}

// ---------------------------------------------------------------------------
// R23 idle gate: no open box + idle too long + unsolved items -> force `open`.
// Logic lives in bin/rulegate (idle-check); this is only the enforcement point,
// because only the extension can see write/edit/bash tool calls.
//   RULEGATE_STATE=<run>/rg_state.json   -> enable
//   fail-open on any unexpected error (never brick a run with a gate bug)
// ---------------------------------------------------------------------------
let lastLabel = "";
const RU_IDLE_ALLOW = /(rulegate_ctl\.py|tsec\.py\s+(start|submit)|platform_do\.py)/i;

function rulegateState(): string | null {
	const env = process.env.RULEGATE_STATE;
	if (env && fs.existsSync(env)) return env;
	// no env: follow the pointer written by `rgkit/eval_boot.py`
	const ptr = path.join(ROOT, "run-current");
	try {
		const p = fs.readFileSync(ptr, "utf-8").trim();
		if (p && fs.existsSync(p)) return p;
	} catch {
		/* no pointer -> gate inert */
	}
	return null;
}

function rulegateStateSafe(): string | null {
	try {
		return rulegateState();
	} catch {
		return null;
	}
}

async function rulegateIdle(): Promise<string | null> {
	const st = rulegateState();
	if (!st) return null;
	const ctl = path.join(ROOT, "bin", "rulegate_ctl.py");
	if (!fs.existsSync(ctl)) return null;
	try {
		// rc=0 means the gate allowed it; its "[RG-OK] ..." text is NOT a block
		await exec(
			PY, [ctl, "--adapter", "none", "--state", st, "idle-check"],
			{ timeout: 8000, windowsHide: true, env: { ...process.env, ...platformEnv() } },
		);
		return null;
	} catch (e: any) {
		const rc = typeof e?.code === "number" ? e.code : -1;
		if (rc === 1) return String(e?.stdout || e?.stderr || "").trim();
		return null; // rc=0 or unexpected -> fail open
	}
}

