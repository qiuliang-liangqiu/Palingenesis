/**
 * trace: append-only JSONL trace for one box / one session.
 *
 * It records decisions and costs, not a second copy of the challenge:
 *   - tool name, args hash, short redacted preview, duration, result size/hash
 *   - turn usage (tokens/cost), assistant preview, stop reason
 *   - flag candidates (deduped; never submitted)
 *
 * Resolution order:
 *   PI_TRACE_FILE=...        explicit file
 *   PI_TRACE_DIR=...         <dir>/trace.jsonl
 *   TEAM_BOX_DIR / PI_BOX_DIR -> <dir>/trace.jsonl
 *   PI_BOX_CODE=...          ~/.pi/agent/teams/<code>/trace.jsonl
 *   cwd under ~/.pi/agent/teams/<code> -> <cwd>/trace.jsonl
 *   PI_TRACE=1               <cwd>/.pi-trace/trace.jsonl
 *   otherwise disabled (no files created in arbitrary projects)
 *
 * team_pool.py sets PI_TRACE_FILE/PI_BOX_CODE/TEAM_BOX_DIR for workers.
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

interface PendingCall {
	tool: string;
	started: number;
	argsHash: string;
	turn: number;
}

const FLAG_PATTERNS = [
	/\b(?:flag|ctf|BaseCTF|DASCTF|CTF2)\{[^{}\s]{4,200}\}/gi,
	/\b[A-Za-z0-9_]{2,32}\{[^{}\s]{6,200}\}/g,
];

let traceFile: string | null = null;
let seq = 0;
let currentTurn = 0;
let sessionId = "";
const pending = new Map<string, PendingCall>();
const seenFlags = new Set<string>();

function envTrim(name: string): string {
	return process.env[name]?.trim() ?? "";
}

function resolveTraceFile(ctx: ExtensionContext): string | null {
	const explicit = envTrim("PI_TRACE_FILE");
	if (explicit) return resolve(explicit);
	const dir = envTrim("PI_TRACE_DIR");
	if (dir) return join(resolve(dir), "trace.jsonl");
	const boxDir = envTrim("TEAM_BOX_DIR") || envTrim("PI_BOX_DIR");
	if (boxDir) return join(resolve(boxDir), "trace.jsonl");
	const code = envTrim("PI_BOX_CODE");
	if (code) return join(PI_ROOT, "teams", code, "trace.jsonl");
	const cwd = resolve(ctx.cwd);
	const teamsRoot = resolve(join(PI_ROOT, "teams"));
	if (cwd === teamsRoot || cwd.startsWith(`${teamsRoot}\\`) || cwd.startsWith(`${teamsRoot}/`)) {
		return join(cwd, "trace.jsonl");
	}
	if (["1", "true", "yes", "on"].includes(envTrim("PI_TRACE").toLowerCase())) {
		return join(cwd, ".pi-trace", "trace.jsonl");
	}
	return null;
}

function sha1(text: string): string {
	return createHash("sha1").update(text).digest("hex");
}

function clip(text: string, limit: number): string {
	const flat = String(text ?? "").replace(/\s+/g, " ").trim();
	return flat.length <= limit ? flat : `${flat.slice(0, Math.max(0, limit - 1))}…`;
}

function redact(text: string): string {
	return text.replace(
		/("(?:password|passwd|pass|token|secret|authorization|cookie|api[_-]?key|private[_-]?key)"\s*:\s*")[^"]*"/gi,
		'$1***"',
	);
}

function safeJson(value: unknown): string {
	try {
		return JSON.stringify(value ?? {});
	} catch {
		return String(value ?? "");
	}
}

function append(event: string, data: Record<string, unknown>): void {
	if (!traceFile) return;
	const record = {
		ts: new Date().toISOString(),
		seq: ++seq,
		event,
		session: sessionId || undefined,
		box: envTrim("PI_BOX_CODE") || undefined,
		...data,
	};
	try {
		mkdirSync(dirname(traceFile), { recursive: true });
		appendFileSync(traceFile, `${JSON.stringify(record)}\n`, "utf8");
	} catch {
		// Tracing must never break the agent.
	}
}

function extractText(content: unknown): string {
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content
		.filter((item): item is { type: string; text?: string } => !!item && typeof item === "object")
		.filter((item) => item.type === "text" && typeof item.text === "string")
		.map((item) => item.text ?? "")
		.join("\n");
}

function logFlagCandidates(text: string, tool: string, callId: string): void {
	if (!text) return;
	for (const pattern of FLAG_PATTERNS) {
		pattern.lastIndex = 0;
		let match: RegExpExecArray | null;
		while ((match = pattern.exec(text)) !== null) {
			const value = match[0];
			if (seenFlags.has(value)) continue;
			seenFlags.add(value);
			append("flag_candidate", {
				value,
				tool,
				call_id: callId,
				preview: clip(text, 300),
			});
		}
	}
}

function usageOf(message: unknown): Record<string, number> | undefined {
	const usage = (message as { usage?: unknown })?.usage;
	if (!usage || typeof usage !== "object") return undefined;
	const raw = usage as Record<string, unknown>;
	const out: Record<string, number> = {};
	for (const key of ["input", "output", "cacheRead", "cacheWrite", "totalTokens"]) {
		const n = Number(raw[key]);
		if (Number.isFinite(n)) out[key] = n;
	}
	const cost = raw.cost;
	if (cost && typeof cost === "object") {
		const total = Number((cost as Record<string, unknown>).total);
		if (Number.isFinite(total)) out.cost = total;
	}
	return Object.keys(out).length > 0 ? out : undefined;
}

function modelLabel(ctx: ExtensionContext): string {
	const model = ctx.model as { provider?: string; id?: string } | undefined;
	if (!model) return "";
	return `${model.provider ?? "?"}/${model.id ?? "?"}`;
}

export default function (pi: ExtensionAPI) {
	pi.on("session_start", async (_event, ctx) => {
		traceFile = resolveTraceFile(ctx);
		seq = 0;
		currentTurn = 0;
		pending.clear();
		seenFlags.clear();
		try {
			sessionId = ctx.sessionManager.getSessionId();
		} catch {
			sessionId = "?";
		}
		append("session_start", {
			cwd: ctx.cwd,
			model: modelLabel(ctx),
			trace_file: traceFile,
			mode: ctx.mode,
		});
	});

	pi.on("session_end", async () => {
		append("session_end", {});
		traceFile = null;
	});

	pi.on("turn_start", async (event) => {
		currentTurn = event.turnIndex;
		append("turn_start", { turn: event.turnIndex });
	});

	pi.on("tool_call", async (event) => {
		const input = safeJson(event.input);
		const argsHash = sha1(input);
		pending.set(event.toolCallId, {
			tool: event.toolName,
			started: Date.now(),
			argsHash,
			turn: currentTurn,
		});
		append("tool_call", {
			tool: event.toolName,
			call_id: event.toolCallId,
			turn: currentTurn,
			args_hash: argsHash,
			args_chars: input.length,
			args_preview: clip(redact(input), 300),
		});
	});

	pi.on("tool_result", async (event) => {
		const text = extractText(event.content);
		const call = pending.get(event.toolCallId);
		pending.delete(event.toolCallId);
		const duration = call ? Date.now() - call.started : 0;
		const resultHash = sha1(text);
		append("tool_result", {
			tool: event.toolName,
			call_id: event.toolCallId,
			turn: call?.turn ?? currentTurn,
			duration_ms: duration,
			result_chars: text.length,
			result_hash: resultHash,
			is_error: event.isError === true,
			preview: clip(text, 400),
			usage: event.usage,
		});
		logFlagCandidates(text, event.toolName, event.toolCallId);
	});

	pi.on("turn_end", async (event) => {
		const message = event.message as { content?: unknown; stopReason?: string } | undefined;
		const assistant = extractText(message?.content);
		append("turn_end", {
			turn: event.turnIndex,
			assistant_preview: clip(assistant, 500),
			tool_results: event.toolResults.length,
			stop_reason: message?.stopReason,
			outcome: event.outcome,
			usage: usageOf(message),
		});
	});

	pi.on("agent_end", async (event) => {
		const messages = Array.isArray(event.messages) ? event.messages : [];
		let stopReason = "";
		for (let i = messages.length - 1; i >= 0; i -= 1) {
			const message = messages[i] as { role?: string; stopReason?: string };
			if (message?.role === "assistant") {
				stopReason = message.stopReason ?? "";
				break;
			}
		}
		append("agent_end", {
			messages: messages.length,
			stop_reason: stopReason,
			will_retry: (event as { willRetry?: boolean }).willRetry === true,
		});
	});

	pi.on("session_compact", async (event) => {
		append("session_compact", {
			reason: event.reason,
			summary_chars: event.compactionEntry?.summary?.length ?? 0,
			from_extension: event.fromExtension === true,
		});
	});
}
