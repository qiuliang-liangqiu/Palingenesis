/**
 * cleanroom-guard: during an evaluation, block reads of previous-run records.
 *
 * Activate with EVAL_CLEANROOM=1 or PI_CLEANROOM=1.
 *
 * Forbidden:
 *   - v1试题/analysis, RESULT-*, LESSONS-*, submitted.txt, transcript/raw run data
 *   - old session JSONL, old team notes/results/flags
 *   - experience_search / board_similar (they search history)
 *
 * Allowed: current box directory (TEAM_BOX_DIR / PI_BOX_DIR), generic skills/tools.
 */
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, relative, resolve } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const EXPLICIT =
	["1", "true", "yes", "on"].includes((process.env.EVAL_CLEANROOM ?? process.env.PI_CLEANROOM ?? "0").toLowerCase());
// 评测 env 存在就自动武装：env.sh 的 export 传不进已在运行的 pi，靠人记必然失效
const BENCH_ENV = ["BENCHMARK_BASE_URL", "BENCHMARK" + "_TOKEN", "BENCHMARK" + "_TASK_ID",
	"TSEC_BASE_URL", "TSEC" + "_TOKEN"].some((k) => !!process.env[k]);
const ENABLED = EXPLICIT || BENCH_ENV;

const CURRENT_BOX = (process.env.TEAM_BOX_DIR || process.env.PI_BOX_DIR || "").trim();
const HOME = homedir();
const DENY_PATTERNS = [
	/[\\/]analysis[\\/]/i,
	/[\\/]RESULT-[^\\/]*\.md$/i,
	/[\\/]LESSONS-[^\\/]*\.md$/i,
	/[\\/]submitted\.txt$/i,
	/[\\/]transcript_[^\\/]*\.md$/i,
	/[\\/]raw_[^\\/]*\.json$/i,
	/[\\/]v1试题[\\/]work[\\/]playbook/i,
	/[\\/]\.pi[\\/]agent[\\/]sessions[\\/]/i,
	/[\\/]_tsec[\\/]/i,
	/[\\/]RECENT-ISSUES[^\\/]*\.md$/i,
	/[\\/]DISTILL-REPORT[^\\/]*\.md$/i,
	/[\\/]Pi-Agent训练白皮书/i,
	// 上一轮的工作目录（带 notes/脚本/flag）： C:\Users\<u>\run26a
	/[\\/]users[\\/][^\\/]+[\\/]run\d+[a-z]?([\\/]|$)/i,
	// postrun --archive 拷贝的归档（含会话记录）
	/[\\/]runs[\\/]\d{8}-\d{6}([\\/]|$)/i,
	// 被重建过的调度状态（任务文本里可能有 flag）
	/jobs\.json\.(bak|corrupt)/i,
];
const HISTORY_TOOLS = new Set(["experience_search", "board_similar"]);

function norm(value: string): string {
	return value.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
}

function inside(path: string, root: string): boolean {
	try {
		const rel = relative(resolve(root), resolve(path));
		return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
	} catch {
		return false;
	}
}

function isForbiddenPath(raw: string, ctxCwd: string): boolean {
	if (!raw) return false;
	const text = norm(raw);
	if (DENY_PATTERNS.some((re) => re.test(text))) return true;
	// Historical team state: allow only the current box.
	if (text.includes("/.pi/agent/teams/") || text.includes("/teams/")) {
		if (!CURRENT_BOX) return true;
		const abs = isAbsolute(raw) ? raw : resolve(ctxCwd, raw);
		return !inside(abs, CURRENT_BOX);
	}
	return false;
}

function commandForbidden(command: string, ctxCwd: string): string | null {
	const lower = command.toLowerCase();
	if (/\b(analysis|result-|lessons-|submitted\.txt|transcript_|raw_)\b/.test(lower)) {
		// Avoid false positives on ordinary words like "result"; only block when a path-like token is present.
		if (/[\\/](analysis|result-|lessons-|submitted\.txt|transcript_|raw_)/i.test(command)) {
			return "historical evaluation file";
		}
	}
	if (/v1试题[\\/]work[\\/]playbook/i.test(command)) return "old task-specific playbook";
	if (/\b(experience_search|board_similar)\b/i.test(command)) return "historical recall tool";
	if (/\brecall\.py\b|fingerprint\.py\s+similar/i.test(command)) return "historical recall script";
	return null;
}

export default function (pi: ExtensionAPI) {
	pi.on("session_start", async (_event, ctx) => {
		// 即使没开也要在页脚说明，否则"以为开着"是最危险的失败模式
		try {
			const why = EXPLICIT ? "explicit" : BENCH_ENV ? "auto: benchmark env" : "";
			ctx?.ui?.setStatus?.("cleanroom", ENABLED
				? "cleanroom: historical records blocked (" + why + ")"
				: "cleanroom: OFF (set EVAL_CLEANROOM=1)");
			if (!ENABLED) {
				ctx?.ui?.notify?.(
					"[cleanroom] EVAL_CLEANROOM 未设置：历史记录/经验检索**没有**被拦截。"
					+ " 评测前必须 `export EVAL_CLEANROOM=1`（env.sh 里的 export 不会传给已在运行的 pi）。",
					"warning",
				);
			}
		} catch {
			/* status is best effort */
		}
	});
	if (!ENABLED) return;

	pi.on("tool_call", async (event, ctx) => {
		if (HISTORY_TOOLS.has(event.toolName)) {
			return { block: true, reason: "cleanroom: historical recall is disabled during evaluation" };
		}
		const input = (event.input ?? {}) as Record<string, unknown>;
		const candidates: string[] = [];
		for (const key of ["path", "file", "file_path", "dir", "directory"]) {
			const value = input[key];
			if (typeof value === "string") candidates.push(value);
		}
		if (event.toolName === "bash" || event.toolName === "grep" || event.toolName === "find" || event.toolName === "ls") {
			const command = typeof input.command === "string" ? input.command : "";
			if (command) {
				const reason = commandForbidden(command, ctx.cwd);
				if (reason) return { block: true, reason: `cleanroom: ${reason}` };
				// 命令里的路径同样要过 deny 规则（否则 cd 到旧 run 目录即可绕过）
				for (const tok of command.split(/[\s;|&()'"=]+/)) {
					if (tok.length < 4 || !/[\/]/.test(tok)) continue;
					if (isForbiddenPath(tok, ctx.cwd)) {
						return { block: true, reason: `cleanroom: historical path in command: ${tok}` };
					}
				}
			}
		}
		for (const raw of candidates) {
			if (isForbiddenPath(raw, ctx.cwd)) {
				return { block: true, reason: `cleanroom: historical evaluation path blocked: ${raw}` };
			}
		}
	});
}
