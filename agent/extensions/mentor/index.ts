/**
 * mentor: cross-tool loop breaker, distilled from PentAGi's execution monitor.
 *
 * Unlike loop-guard (bash-only, can block), mentor is advisory:
 *   - same tool + same args 3x  -> nudge to write the hypothesis / switch
 *   - same tool + same args 5x  -> stronger "change the experiment" nudge
 *   - 8 calls without a new result hash -> "no new information" nudge
 *
 * It never blocks a tool. Use loop-guard for hard bash blocking.
 *
 * Env:
 *   PI_MENTOR=0
 *   PI_MENTOR_SAME_WARN=3
 *   PI_MENTOR_SAME_STRONG=5
 *   PI_MENTOR_NO_NEW=8
 *   PI_MENTOR_WINDOW=30
 *   PI_MENTOR_COOLDOWN=5
 *   PI_MENTOR_LOG=... (default: TEAM_BOX_DIR/mentor.jsonl if present)
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const ENABLED = (process.env.PI_MENTOR ?? "1").toLowerCase() !== "0";
const SAME_WARN = Math.max(2, Number(process.env.PI_MENTOR_SAME_WARN ?? "3") || 3);
const SAME_STRONG = Math.max(SAME_WARN + 1, Number(process.env.PI_MENTOR_SAME_STRONG ?? "5") || 5);
const NO_NEW = Math.max(3, Number(process.env.PI_MENTOR_NO_NEW ?? "8") || 8);
const WINDOW = Math.max(5, Number(process.env.PI_MENTOR_WINDOW ?? "30") || 30);
const COOLDOWN = Math.max(1, Number(process.env.PI_MENTOR_COOLDOWN ?? "5") || 5);

interface Entry {
	key: string;
	tool: string;
	argsPreview: string;
	resultHash: string;
	resultPreview: string;
}

const recent: Entry[] = [];
let callIndex = 0;
let lastWarnCall = -1000;

function sha1(text: string): string {
	return createHash("sha1").update(text).digest("hex");
}

function clip(text: string, limit: number): string {
	const flat = String(text ?? "").replace(/\s+/g, " ").trim();
	return flat.length <= limit ? flat : `${flat.slice(0, Math.max(0, limit - 1))}…`;
}

function safeJson(value: unknown): string {
	try {
		return JSON.stringify(value ?? {});
	} catch {
		return String(value ?? "");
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

function shouldSkip(tool: string): boolean {
	return /^(board_|memory_|idea_|finding_|plan_|trace_|todo)/.test(tool);
}

function logMentor(event: Record<string, unknown>): void {
	const explicit = process.env.PI_MENTOR_LOG?.trim();
	if (explicit) {
		try {
			mkdirSync(dirname(explicit), { recursive: true });
			appendFileSync(explicit, `${JSON.stringify({ ts: new Date().toISOString(), ...event })}\n`, "utf8");
		} catch {
			// ignore
		}
		return;
	}
	const boxDir = (process.env.TEAM_BOX_DIR || process.env.PI_BOX_DIR || "").trim();
	if (!boxDir) return;
	const file = join(boxDir, "mentor.jsonl");
	try {
		mkdirSync(boxDir, { recursive: true });
		appendFileSync(file, `${JSON.stringify({ ts: new Date().toISOString(), ...event })}\n`, "utf8");
	} catch {
		// ignore
	}
}

function noNewStreak(): number {
	let streak = 0;
	for (let i = recent.length - 1; i >= 0; i -= 1) {
		streak += 1;
		if (i === 0) break;
		if (recent[i].resultHash !== recent[i - 1].resultHash) break;
	}
	return streak;
}

export default function (pi: ExtensionAPI) {
	if (!ENABLED) return;

	pi.on("session_start", async () => {
		recent.length = 0;
		callIndex = 0;
		lastWarnCall = -1000;
	});

	pi.on("tool_result", async (event) => {
		if (shouldSkip(event.toolName)) return;
		callIndex += 1;
		const args = safeJson(event.input);
		const result = extractText(event.content);
		const entry: Entry = {
			key: `${event.toolName}|${sha1(args)}`,
			tool: event.toolName,
			argsPreview: clip(args, 220),
			resultHash: sha1(result),
			resultPreview: clip(result, 220),
		};
		recent.push(entry);
		if (recent.length > WINDOW) recent.splice(0, recent.length - WINDOW);

		const same = recent.filter((item) => item.key === entry.key).length;
		const noNew = noNewStreak();
		const cooldownOk = callIndex - lastWarnCall >= COOLDOWN;
		let message = "";
		let trigger = "";

		if (same >= SAME_STRONG && cooldownOk) {
			trigger = "same_strong";
			message =
				`[mentor] 同一调用已经出现 ${same} 次：${entry.tool} ${entry.argsPreview}. ` +
				`这大概率不是新实验。先写清“当前假设 / 上次失败边界 / 这次要区分的分歧”，` +
				`然后换一个真正不同的动作（参数、路径、payload、工具或子目标）。`;
		} else if (same >= SAME_WARN && cooldownOk) {
			trigger = "same_warn";
			message =
				`[mentor] 同一调用出现 ${same} 次：${entry.tool} ${entry.argsPreview}. ` +
				`如果只是重试，先记录这次预期会观察到什么不同；否则换一个能区分假设的动作。`;
		} else if (noNew >= NO_NEW && cooldownOk) {
			trigger = "no_new";
			message =
				`[mentor] 最近 ${noNew} 次工具结果没有产生新的结果 hash。 ` +
				`不要继续加码同一路线；写下“已排除/仍未验证”，换目标或换层（应用→数据→依赖→协议→边界）。`;
		}

		if (!message) return;
		lastWarnCall = callIndex;
		logMentor({
			trigger,
			tool: entry.tool,
			same,
			no_new: noNew,
			args: entry.argsPreview,
			result: entry.resultPreview,
		});
		pi.sendMessage(
			{
				customType: "mentor",
				content: message,
				display: false,
			},
			{ deliverAs: "steer" },
		);
	});
}
