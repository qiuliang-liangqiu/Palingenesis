/**
 * board: durable memory / idea board + optional observer sidecar.
 *
 * This is the "first step" distilled from Cairn / nvwabase / BreachWeave:
 *   - memory = durable facts, evidence, failure boundaries, hints, constraints
 *   - ideas  = hypotheses with pending/testing/verified/failed/skipped
 *   - board  = one JSON file per workspace (./.pi-board/board.json by default)
 *
 * Tools are thin wrappers around ~/.pi/agent/bin/board.py so the same board can
 * be read/written from shell, cron, team workers, or other agents.
 *
 * Env:
 *   PI_BOARD_DIR=...             board directory or board.json (default ./.pi-board)
 *   PI_BOARD_PYTHON=...          python executable (default python/python3)
 *   PI_BOARD_SCRIPT=...          board.py path
 *   PI_BOARD_OBSERVER=0          disable observer
 *   PI_BOARD_OBSERVER_EVERY=6    review every N turns
 *   PI_BOARD_OBSERVER_MODEL=provider/model  optional observer model
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

// Agent root: the image installs to /opt/agent and may not export
// PI_CODING_AGENT_DIR into every child process, so falling back to
// ~/.pi/agent alone produced "board.py not found: /root/.pi/agent/bin/board.py"
// (100+ errors per hosted run). Prefer the env var, then the directory this
// extension actually lives in (<root>/extensions/board), then the old default.
const HERE = dirname(fileURLToPath(import.meta.url));

function resolveAgentRoot(): string {
	const env = process.env.PI_CODING_AGENT_DIR?.trim();
	if (env) return env;
	const cands = [resolve(HERE, "..", ".."), join(homedir(), ".pi", "agent"), "/opt/agent"];
	for (const c of cands) {
		try {
			if (existsSync(join(c, "bin"))) return c;
		} catch {
			/* keep looking */
		}
	}
	return cands[1];
}

const PI_ROOT = resolveAgentRoot();

const MEMORY_KINDS = ["fact", "evidence", "failure", "hint", "constraint", "note"] as const;
const IDEA_STATUSES = ["pending", "testing", "verified", "failed", "skipped"] as const;

const MEMORY_CAP = 12;
const IDEA_CAP = 8;
const HEARTBEAT_S = Math.max(0, Number(process.env.PI_BOARD_HEARTBEAT_S ?? "60") || 60);

// Windows: "python" on PATH is often the Store stub (exits 49). Probe candidates.
function pickPython(explicit?: string): string {
	const cands: Array<string | undefined> = [explicit?.trim(), process.env.PI_PYTHON?.trim(), process.env.PYTHON?.trim()];
	if (process.platform === "win32") {
		cands.push("python3", "python");
		const local = process.env.LOCALAPPDATA;
		if (local) {
			cands.push(join(local, "Python", "bin", "python.exe"));
			try {
				for (const d of readdirSync(join(local, "Programs", "Python"))) {
					if (d.startsWith("Python3")) cands.push(join(local, "Programs", "Python", d, "python.exe"));
				}
			} catch {
				/* no per-user installs */
			}
		}
	} else {
		cands.push("python3", "python");
	}
	for (const c of cands) {
		if (!c) continue;
		if (c.includes("/") || c.includes("\\")) {
			if (!existsSync(c)) continue;
		}
		try {
			if (spawnSync(c, ["-c", "print(1)"], { timeout: 5000 }).status === 0) return c;
		} catch {
			/* next candidate */
		}
	}
	return process.platform === "win32" ? "python3" : "python3";
}

const PYTHON = pickPython(process.env.PI_BOARD_PYTHON);
const AGENT_ROOT = PI_ROOT;
const BOARD_SCRIPT =
	process.env.PI_BOARD_SCRIPT?.trim() ||
	join(AGENT_ROOT, "bin", "board.py");

const OBSERVER_ENABLED = (process.env.PI_BOARD_OBSERVER ?? "1").toLowerCase() !== "0";
const OBSERVER_EVERY = Math.max(2, Number(process.env.PI_BOARD_OBSERVER_EVERY ?? "6") || 6);
const OBSERVER_EVENT_MIN = Math.max(1, Number(process.env.PI_BOARD_OBSERVER_EVENT_MIN ?? "2") || 2);
const OBSERVER_EVENT = (process.env.PI_BOARD_OBSERVER_EVENT ?? "1").toLowerCase() !== "0";
const OBSERVER_MAX_TOKENS = Math.max(256, Number(process.env.PI_BOARD_OBSERVER_MAX_TOKENS ?? "1200") || 1200);

type MemoryKind = (typeof MEMORY_KINDS)[number];
type IdeaStatus = (typeof IDEA_STATUSES)[number];

interface BoardToolLog {
	toolName: string;
	args: string;
	result: string;
	isError: boolean;
}

interface ObserverAction {
	memory?: Array<{
		action?: "add" | "update" | "delete";
		entry_id?: string;
		kind?: MemoryKind;
		title?: string;
		summary?: string;
		content?: string;
		evidence?: string;
		refs?: string[];
		supports?: string[];
		source?: string;
	}>;
	ideas?: Array<{
		action?: "add" | "update" | "delete";
		idea_id?: string;
		content?: string;
		status?: IdeaStatus;
		result?: string;
		refs?: string[];
		from?: string[];
	}>;
	reminder?: string;
	handoff?: string;
}

const recentToolLogs: BoardToolLog[] = [];
let turnCount = 0;
let lastReviewTurn = 0;
let lastBoardHash = "";
let pendingBoardReview = false;
let reviewInFlight = false;
let lastInjectedHash = "";
let observerWarned = false;
let hintSent = false;
let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
let heartbeatInFlight = false;

const TBENCH_WORK = (process.env.TBENCH_WORK_DIR || process.env.PI_WORK_DIR || "").trim();
// Local/standalone installs do not set TBENCH_WORK_DIR; fall back to the agent
// root so box_select still isolates board/findings under <agent>/teams/<code>/
// (same layout used by team_pool.py, conclude.py and worker_result.py).
const BOX_BASE = TBENCH_WORK || PI_ROOT;

function currentBox(): string {
	const env = (process.env.PI_BOX_CODE || "").trim();
	if (env) return env;
	try {
		return readFileSync(join(BOX_BASE, ".current-box"), "utf8").trim();
	} catch {
		return "";
	}
}

function boardRoot(ctx: ExtensionContext): string {
	const env = process.env.PI_BOARD_DIR?.trim();
	if (env) return resolve(env);
	const code = currentBox();
	if (code) {
		const boxDir = (process.env.TEAM_BOX_DIR || process.env.PI_BOX_DIR || "").trim();
		if (boxDir) return join(resolve(boxDir), ".pi-board");
		return join(BOX_BASE, "teams", code, ".pi-board");
	}
	return join(ctx.cwd, ".pi-board");
}

function clip(text: string, limit: number): string {
	const flat = String(text ?? "").replace(/\s+/g, " ").trim();
	return flat.length <= limit ? flat : `${flat.slice(0, Math.max(0, limit - 1))}…`;
}

function boardErrorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	const stderr = anyError?.stderr ? String(anyError.stderr).trim() : "";
	const stdout = anyError?.stdout ? String(anyError.stdout).trim() : "";
	return stderr || stdout || anyError?.message || String(error);
}

function runBoard(ctx: ExtensionContext, args: string[], allowMissing = false): string {
	try {
		if (!existsSync(BOARD_SCRIPT)) {
			throw new Error(`board.py not found: ${BOARD_SCRIPT}`);
		}
		return execFileSync(PYTHON, [BOARD_SCRIPT, "--board", boardRoot(ctx), ...args], {
			encoding: "utf8",
			timeout: 15_000,
			windowsHide: true,
			// Node's execFileSync inherits stderr by default; without this, board.py
			// validation errors bypass the tool result and overwrite the TUI/input box.
			stdio: ["ignore", "pipe", "pipe"],
			env: process.env,
		}).trim();
	} catch (error) {
		const text = boardErrorText(error);
		if (allowMissing && /no entry|board is empty|No memory|No ideas/i.test(text)) return "";
		throw new Error(text);
	}
}

const FP_SCRIPT =
	process.env.PI_FINGERPRINT_SCRIPT?.trim() || join(PI_ROOT, "bin", "fingerprint.py");

function boardFilePath(ctx: ExtensionContext): string {
	const root = boardRoot(ctx);
	return root.endsWith(".json") ? root : join(root, "board.json");
}

function workerName(value?: string): string {
	return (value?.trim() || process.env.TEAM_WORKER_JOB?.trim() || process.env.TEAM_WORKER_ROLE?.trim() || "main");
}

function defaultBoardStatus(): string {
	return OBSERVER_ENABLED ? "board + observer" : "board";
}

/**
 * Surface board diagnostics in the footer instead of appending an error toast/chat
 * line that can cover the input box while the agent is working.
 */
function boardStatus(ctx: ExtensionContext, message: string, ttlMs = 8000): void {
	if (!ctx.hasUI) return;
	try {
		ctx.ui.setStatus("board", clip(`board: ${message}`, 140));
		const timer = setTimeout(() => {
			try {
				ctx.ui.setStatus("board", defaultBoardStatus());
			} catch {
				/* session may have been disposed */
			}
		}, ttlMs);
		timer.unref?.();
	} catch {
		/* UI status is best-effort; never fail a tool for display */
	}
}

function clipTitle(value: string | undefined): string | undefined {
	if (value === undefined) return undefined;
	const trimmed = value.trim();
	if (trimmed.length <= 200) return trimmed;
	return `${trimmed.slice(0, 199)}…`;
}

function boardToolError(prefix: string, error: unknown) {
	const message = boardErrorText(error).replace(/^board:\s*/i, "");
	const expected = /^(memory cap reached|title too long|summary too long|evidence too long|duplicate memory|summary\/content is required)/i.test(message);
	// Expected validation rejections are normal board guidance, not runtime errors:
	// keeping isError=false avoids the red error tool card in the TUI.
	return toolResult(`${prefix}: ${message}`, {}, !expected);
}

function startHeartbeat(ctx: ExtensionContext): void {
	if (HEARTBEAT_S <= 0 || heartbeatTimer) return;
	const tick = async () => {
		if (heartbeatInFlight) return;
		heartbeatInFlight = true;
		try {
			const raw = runBoard(ctx, ["--json", "idea", "list"], true);
			if (!raw) return;
			const ideas = JSON.parse(raw) as Array<{ id?: string; worker?: string; status?: string }>;
			const owner = workerName();
			for (const idea of ideas) {
				if (!idea?.id || idea.worker !== owner || idea.status !== "testing") continue;
				try {
					runBoard(ctx, ["idea", "heartbeat", idea.id, "--worker", owner]);
				} catch {
					// expired/lease changed: claim again if needed
				}
			}
		} catch {
			// board missing/unreadable
		} finally {
			heartbeatInFlight = false;
		}
	};
	heartbeatTimer = setInterval(tick, HEARTBEAT_S * 1000);
	heartbeatTimer.unref?.();
}

function runFingerprint(ctx: ExtensionContext, args: string[]): string {
	if (!existsSync(FP_SCRIPT)) throw new Error(`fingerprint.py not found: ${FP_SCRIPT}`);
	return execFileSync(
		PYTHON,
		[FP_SCRIPT, "similar", "--root", PI_ROOT, "--board", boardFilePath(ctx), ...args],
		{ encoding: "utf8", timeout: 20_000, windowsHide: true, stdio: ["ignore", "pipe", "pipe"], env: process.env },
	).trim();
}

function toolResult(text: string, details: Record<string, unknown> = {}, isError = false) {
	return {
		content: [{ type: "text" as const, text: text.trim() || "(empty)" }],
		details,
		isError,
	};
}

function memoryKindParam() {
	return Type.Union(MEMORY_KINDS.map((kind) => Type.Literal(kind)));
}

function ideaStatusParam() {
	return Type.Union(IDEA_STATUSES.map((status) => Type.Literal(status)));
}

function refsArgs(refs: string[] | undefined): string[] {
	return refs && refs.length > 0 ? ["--refs", ...refs] : [];
}

// ---------------------------------------------------------------------------
// Observer prompt: short version of BreachWeave's sidecar contract.
// ---------------------------------------------------------------------------

const OBSERVER_SYSTEM_PROMPT = `你是 CTF 解题 Agent 的 observer sidecar（旁路观察者）。

你不是 solver。你不执行工具、不推进攻击、不提交 flag。
你的唯一职责是维护当前 workspace 的 memory / idea 看板，让它紧凑、准确、耐压缩。

## 默认动作优先级

NO_CHANGE > 更新已有条目 > 删除过时条目 > 新增条目。

默认先闭环已有主线，再收缩，最后才扩张。
没有足够强的新证据时，输出空动作。

## Memory（durable facts）

只保留压缩后仍然必须留下的事实、证据、失败边界、约束、提示。
- 合并重于累加；同一主题优先 update，不要新增近义条目。
- failure 要写成边界结论，例如“/login 的 union/time/error SQLi 均失败，疑似参数化”，不要写动作流水。
- 环境限制（无外网、只读文件系统、缺少依赖）优先记录。
- 默认目标：memory ≤ 12 条。

## Ideas（hypotheses）

idea 只表示“接下来值得测试什么”，不是事实，也不是过程记录。
- 好的 idea 必须具体、可执行、可验证。
- 新证据只是让现有路线更具体时，update 现有 idea，不要拆出近义分支。
- 只有真正打开不同攻击方向时才 add。
- 默认目标：ideas ≤ 8 条。
- 把 idea 标成 failed 必须非常保守：先问“失败的是整条路线，还是只是某个 payload/子分支/编码/利用姿势？”不能明确排除就保持 testing，或把失败边界写进 memory。
- verified / failed 的 result 必须包含决定性证据摘要，不能只写“成功了/失败了”。

## 任务一致性（防止旧看板带偏）

看板 / handoff 可能来自上一个任务。先对比「最近 solver 活动」和看板里的旧目标：
- 如果最近活动明显在响应用户的新请求（例如安装、维护、另一道题），**不要**写 reminder 把 solver 拉回旧任务；
- 这种情况应保持旧 memory/idea 不动，只在确有帮助时把过期 handoff 清空，或建议删除过时条目；
- reminder 只能针对最近活动里实际出现的低效行为，不能基于旧看板的残留目标。

## 低效提醒

只有同时满足以下条件才写 reminder：
1. 当前方法明显低效、重复、低信息增量；
2. 这种状态持续出现，不是正常验证中的短暂停留；
3. solver 不在合理主线的正常推进阶段；
4. 之前提醒过的话，之后几轮没有真正改线。

reminder 必须短、具体、可执行，包含“当前低效行为 + 更高效的替代方向”。

## 交接文档（handoff）

每轮最多更新一次，≤120 字，面向「下一个接手这个箱子的 worker」：
写当前目标、已确认的入口/凭据、下一步动作、已排除的方向。没有实质变化就留空。

## 边（证据链）

- 每条 idea 用 from 指向它依赖的 memory id；每条 memory 用 supports 指向它支撑的 idea id。
- 新 idea 来自哪些 fact 就写 from；验证后产生的结论用 memory 记录并 supports 该 idea。
- 删除/失效一条 fact 时，依赖它的 idea 会自动标 STALE：要么补新证据 update，要么把 idea 标 failed/skipped 并写清边界。

## 输出契约

只输出一个 JSON 对象，不要 markdown 代码块，不要解释。
没有改动：
{"memory":[],"ideas":[],"reminder":""}

有改动：
{
  "memory": [
    {"action":"add","kind":"fact|evidence|failure|hint|constraint|note","title":"...","summary":"...","evidence":"...","refs":["..."],"supports":["i001"],"source":"observer"},
    {"action":"update","entry_id":"m001","title":"...","summary":"...","evidence":"...","kind":"fact","refs":["..."],"supports":["i001"]},
    {"action":"delete","entry_id":"m001"}
  ],
  "ideas": [
    {"action":"add","content":"...","status":"pending","result":"","refs":["..."],"from":["m001"]},
    {"action":"update","idea_id":"i001","status":"testing","result":"...","from":["m001"]},
    {"action":"delete","idea_id":"i001"}
  ],
  "handoff": "≤120字交接：目标/已确认/下一步/已排除（无变化留空）",
  "reminder": ""
}

约束：
- 每轮最多 4 个动作。
- 不要新增与现有条目近义的内容；先检查看板。
- 不要把动作流水写进 memory。
- 不要为了“看起来有动作”而修改。`;

function formatToolLogs(logs: BoardToolLog[]): string {
	if (logs.length === 0) return "(no recent tool calls)";
	return logs
		.slice(-12)
		.map((log, index) => {
			const status = log.isError ? "error" : "ok";
			return [
				`### ${index + 1}. [${status}] ${log.toolName}`,
				`args: ${log.args || "-"}`,
				`result: ${log.result || "-"}`,
			].join("\n");
		})
		.join("\n\n");
}

function extractAssistantText(message: unknown): string {
	const content = (message as { content?: unknown })?.content;
	if (typeof content === "string") return content;
	if (!Array.isArray(content)) return "";
	return content
		.filter((item): item is { type: string; text?: string } => !!item && typeof item === "object")
		.filter((item) => item.type === "text" && typeof item.text === "string")
		.map((item) => item.text ?? "")
		.join("\n")
		.trim();
}

function parseObserverJson(text: string): ObserverAction | undefined {
	const trimmed = text.trim();
	if (!trimmed || /^NO_CHANGE\b/i.test(trimmed)) return { memory: [], ideas: [], reminder: "" };
	const start = trimmed.indexOf("{");
	const end = trimmed.lastIndexOf("}");
	if (start < 0 || end <= start) return undefined;
	try {
		const parsed = JSON.parse(trimmed.slice(start, end + 1)) as ObserverAction;
		return parsed && typeof parsed === "object" ? parsed : undefined;
	} catch {
		return undefined;
	}
}

function resolveObserverModel(ctx: ExtensionContext) {
	const spec = process.env.PI_BOARD_OBSERVER_MODEL?.trim();
	if (spec) {
		const slash = spec.indexOf("/");
		if (slash > 0) {
			const provider = spec.slice(0, slash);
			const modelId = spec.slice(slash + 1);
			const found = ctx.modelRegistry.find(provider, modelId);
			if (found) return found;
		}
	}
	return ctx.model ?? null;
}

function applyObserverAction(ctx: ExtensionContext, action: ObserverAction): string[] {
	const applied: string[] = [];
	for (const item of action.memory ?? []) {
		try {
			if (item.action === "delete" && item.entry_id) {
				runBoard(ctx, ["memory", "delete", item.entry_id]);
				applied.push(`memory delete ${item.entry_id}`);
				continue;
			}
			if (item.action === "update" && item.entry_id) {
				const args = ["memory", "update", item.entry_id];
				if (item.kind) args.push("--kind", item.kind);
				const title = clipTitle(item.title);
				if (title) args.push(`--title=${title}`);
				if (item.summary ?? item.content) args.push(`--summary=${item.summary ?? item.content}`);
				if (item.evidence !== undefined) args.push(`--evidence=${item.evidence}`);
				if (item.refs) args.push(...refsArgs(item.refs));
				if (item.supports) args.push("--supports", ...item.supports);
				if (item.source) args.push("--source", item.source);
				runBoard(ctx, args);
				applied.push(`memory update ${item.entry_id}`);
				continue;
			}
			if (item.action === "add" && (item.summary ?? item.content) && item.kind) {
				const args = ["memory", "add", "--kind", item.kind, `--summary=${item.summary ?? item.content}`, "--upsert"];
				const title = clipTitle(item.title);
				if (title) args.push(`--title=${title}`);
				if (item.evidence) args.push(`--evidence=${item.evidence}`);
				if (item.refs) args.push(...refsArgs(item.refs));
				if (item.supports) args.push("--supports", ...item.supports);
				args.push("--source", item.source || "observer");
				runBoard(ctx, args);
				applied.push(`memory add [${item.kind}]`);
			}
		} catch (error) {
			applied.push(`memory ${item.action ?? "?"} failed: ${clip(boardErrorText(error), 160)}`);
		}
	}
	for (const item of action.ideas ?? []) {
		try {
			if (item.action === "delete" && item.idea_id) {
				runBoard(ctx, ["idea", "delete", item.idea_id]);
				applied.push(`idea delete ${item.idea_id}`);
				continue;
			}
			if (item.action === "update" && item.idea_id) {
				const args = ["idea", "update", item.idea_id];
				if (item.status) args.push("--status", item.status);
				if (item.result !== undefined) args.push(`--result=${item.result}`);
				if (item.refs) args.push(...refsArgs(item.refs));
				if (item.from) args.push("--from", ...item.from);
				runBoard(ctx, args);
				applied.push(`idea update ${item.idea_id}`);
				continue;
			}
			if (item.action === "add" && item.content) {
				const args = ["idea", "add", `--content=${item.content}`, "--upsert"];
				if (item.status) args.push("--status", item.status);
				if (item.result !== undefined) args.push(`--result=${item.result}`);
				if (item.refs) args.push(...refsArgs(item.refs));
				if (item.from) args.push("--from", ...item.from);
				runBoard(ctx, args);
				applied.push(`idea add [${item.status ?? "pending"}]`);
			}
		} catch (error) {
			applied.push(`idea ${item.action ?? "?"} failed: ${clip(boardErrorText(error), 160)}`);
		}
	}
	if (typeof action.handoff === "string" && action.handoff.trim()) {
		try {
			runBoard(ctx, ["handoff", "set", "--text", action.handoff.trim(), "--source", "observer"]);
			applied.push("handoff updated");
		} catch (error) {
			applied.push(`handoff failed: ${clip(boardErrorText(error), 160)}`);
		}
	}
	return applied;
}

async function runObserverReview(pi: ExtensionAPI, ctx: ExtensionContext, force = false): Promise<void> {
	if (reviewInFlight) return;
	if (!force && (!OBSERVER_ENABLED || recentToolLogs.length === 0)) return;
	const model = resolveObserverModel(ctx);
	if (!model) {
		if (!observerWarned) {
			observerWarned = true;
			boardStatus(ctx, "observer: no model available");
		}
		return;
	}
	let reasonClaimed = false;
	try {
		runBoard(ctx, ["reason", "claim", "--worker", workerName(), "--ttl", "300"]);
		reasonClaimed = true;
	} catch {
		return;
	}
	reviewInFlight = true;
	try {
		try {
			runBoard(ctx, ["candidate", "merge", "--max", "8"]);
		} catch {
			/* merge is best-effort; candidates stay queued */
		}
		const boardText = runBoard(ctx, ["context", "--max-chars", "6000"], true);
		if (!boardText || boardText === "Board is empty.") return;
		const userPrompt = [
			"## Current board",
			boardText,
			"",
			"## Recent solver activity",
			formatToolLogs(recentToolLogs),
			"",
			"## Task",
			"审查上面的看板和最近活动。只维护真正值得保留的 memory / ideas。",
			"没有改动就返回 {\"memory\":[],\"ideas\":[],\"reminder\":\"\"}。",
		].join("\n");

		const response = await ctx.modelRegistry.complete(
			model,
			{
				systemPrompt: OBSERVER_SYSTEM_PROMPT,
				messages: [
					{
						role: "user",
						content: [{ type: "text", text: userPrompt }],
						timestamp: Date.now(),
					},
				],
			},
			{
				maxTokens: OBSERVER_MAX_TOKENS,
				signal: ctx.signal,
				cacheRetention: "none",
				sessionId: randomUUID(),
			},
		);
		if (response.stopReason === "aborted") return;
		const text = response.content
			.filter((item): item is { type: "text"; text: string } => item.type === "text")
			.map((item) => item.text)
			.join("\n");
		const action = parseObserverJson(text);
		if (!action) {
			boardStatus(ctx, "observer: response was not valid JSON; skipped");
			return;
		}
		const applied = applyObserverAction(ctx, action);
		lastInjectedHash = "";
		if (!ctx.hasUI) console.error(`[board-observer] applied=${applied.length} reminder=${Boolean(action.reminder)}`);
		if (applied.length > 0) {
			recentToolLogs.length = 0;
			boardStatus(ctx, `observer: ${applied.join("; ")}`);
		}
		const reminder = (action.reminder ?? "").trim();
		if (reminder) {
			pi.sendMessage(
				{
					customType: "board-observer",
					content: `[board observer] ${reminder}`,
					display: false,
				},
				{ deliverAs: "nextTurn" },
			);
		}
	} catch (error) {
		boardStatus(ctx, `observer failed: ${boardErrorText(error)}`);
	} finally {
		if (reasonClaimed) {
			try {
				runBoard(ctx, ["reason", "release", "--worker", workerName()]);
			} catch {
				// lease may have expired; ignore
			}
		}
		reviewInFlight = false;
	}
}

export default function (pi: ExtensionAPI) {
	pi.on("session_start", async (_event, ctx) => {
		turnCount = 0;
		lastReviewTurn = 0;
		lastBoardHash = "";
		pendingBoardReview = false;
		try {
			lastBoardHash = createHash("sha1")
				.update(runBoard(ctx, ["context", "--max-chars", "5000"], true))
				.digest("hex");
		} catch {
			lastBoardHash = "";
		}
		lastInjectedHash = "";
		hintSent = false;
		recentToolLogs.length = 0;
		observerWarned = false;
		startHeartbeat(ctx);
		try {
			if (ctx.hasUI) {
				ctx.ui.setStatus("board", OBSERVER_ENABLED ? "board + observer" : "board");
			}
		} catch {
			// UI failures must not break the board.
		}
	});

	pi.on("session_end", async (_event, ctx) => {
		if (heartbeatTimer) {
			clearInterval(heartbeatTimer);
			heartbeatTimer = null;
		}
		// single-writer drain + deterministic handoff so the next session starts oriented
		try {
			runBoard(ctx, ["candidate", "merge", "--max", "20"]);
		} catch {
			/* best effort */
		}
		try {
			const current = runBoard(ctx, ["handoff", "show", "--raw"], true);
			if (!current || !current.trim() || current === "(empty)") runBoard(ctx, ["handoff", "auto"]);
		} catch {
			/* best effort */
		}
		recentToolLogs.length = 0;
	});

	// Inject a compact snapshot at the start of user runs. Skip if unchanged.
	pi.on("before_agent_start", async (event, ctx) => {
		if (process.env.PI_BOARD_AUTO === "0") return;
		if (event.messageType !== "user") return;
		try {
			const text = runBoard(ctx, ["context", "--max-chars", "4000"], true);
			if (!text || text === "Board is empty.") {
				if (hintSent) return;
				hintSent = true;
				return {
					message: {
						customType: "board-hint",
						content:
							"Board tools are available for this workspace: board_summary, memory_add/list/show/update/delete, idea_add/list/search/update/delete. " +
							"Use memory for durable facts/evidence/failure boundaries/hints/constraints; use ideas for concrete testable hypotheses. " +
							"Keep memory <= 12 and ideas <= 8; update/merge instead of adding near-duplicates. " +
							"Also available when loaded: idea_claim/heartbeat/release/conclude for lease-based work, board_complete for goal completion, board_family/board_playbook/board_similar for family-level playbook transfer, experience_search for past boards/traces/findings, web_request/web_extract/web_browser/web_matrix for HTTP/browser work, oracle_combo for scoring oracles, relay_plan/relay_verify for internal services, finding_add/verify/handoff for evidence-gated findings, plan_task for a 3-7 step plan.",
						display: false,
					},
				};
			}
			hintSent = true;
			const hash = createHash("sha1").update(text).digest("hex");
			if (hash === lastInjectedHash) return;
			lastInjectedHash = hash;
			return {
				message: {
					customType: "board-snapshot",
					content: `${text}

## Board rules
- memory = durable facts/evidence/failures/hints/constraints; do not log actions.
- ideas = concrete testable hypotheses; update status as you test them.
- Before retrying a vector, search the board; after a result, update the idea and add only durable facts.`,
					display: false,
				},
			};
		} catch {
			// A missing/broken board must not block the agent.
		}
	});

	// Remember recent tools for the observer. Keep only compact previews.
	pi.on("tool_result", async (event) => {
		const input = (() => {
			try {
				return JSON.stringify(event.input ?? {});
			} catch {
				return String(event.input ?? "");
			}
		})();
		let resultText = "";
		if (Array.isArray(event.content)) {
			resultText = event.content
				.filter((item): item is { type: string; text?: string } => !!item && typeof item === "object")
				.filter((item) => item.type === "text" && typeof item.text === "string")
				.map((item) => item.text ?? "")
				.join("\n");
		}
		recentToolLogs.push({
			toolName: event.toolName,
			args: clip(input, 220),
			result: clip(resultText || String(event.details ?? ""), 360),
			isError: event.isError === true,
		});
		if (recentToolLogs.length > 40) recentToolLogs.splice(0, recentToolLogs.length - 40);
	});

	pi.on("turn_end", async (event, ctx) => {
		turnCount += 1;
		// drain queued candidates every turn (local, deterministic, no model call)
		try {
			runBoard(ctx, ["candidate", "merge", "--max", "8"]);
		} catch {
			/* best effort */
		}
		// keep a deterministic handoff available even without the observer model
		if (turnCount % 6 === 1) {
			try {
				const cur = runBoard(ctx, ["handoff", "show", "--raw"], true);
				if (!cur || !cur.trim()) runBoard(ctx, ["handoff", "auto"]);
			} catch {
				/* best effort */
			}
		}
		if (!OBSERVER_ENABLED || reviewInFlight) return;
		if (recentToolLogs.length === 0) return;

		let boardHash = "";
		try {
			const context = runBoard(ctx, ["context", "--max-chars", "5000"], true);
			boardHash = createHash("sha1").update(context).digest("hex");
		} catch {
			// board missing/unreadable must not block the agent
		}
		if (OBSERVER_EVENT && boardHash && lastBoardHash && boardHash !== lastBoardHash) {
			pendingBoardReview = true;
		}
		const eventReady = pendingBoardReview && turnCount - lastReviewTurn >= OBSERVER_EVENT_MIN;
		const timerReady = turnCount - lastReviewTurn >= OBSERVER_EVERY;
		if (!eventReady && !timerReady) return;

		lastReviewTurn = turnCount;
		pendingBoardReview = false;
		await runObserverReview(pi, ctx);
		try {
			const after = runBoard(ctx, ["context", "--max-chars", "5000"], true);
			lastBoardHash = createHash("sha1").update(after).digest("hex");
		} catch {
			lastBoardHash = boardHash;
		}
	});

	// A manual trigger, useful when the observer is disabled or the agent is stuck.
	pi.registerCommand("observe", {
		description: "Run the board observer now",
		handler: async (_args, ctx) => {
			if (!OBSERVER_ENABLED) {
				boardStatus(ctx, "observer is disabled (PI_BOARD_OBSERVER=0)");
				return;
			}
			await runObserverReview(pi, ctx, true);
		},
	});

	pi.registerCommand("board", {
		description: "Show the current memory/idea board",
		handler: async (_args, ctx) => {
			try {
				const summary = runBoard(ctx, ["summary"]);
				if (ctx.hasUI) ctx.ui.notify(summary, "info");
			} catch (error) {
				boardStatus(ctx, boardErrorText(error));
			}
		},
	});

	// ---- tools -------------------------------------------------------------

	pi.registerTool({
		name: "box_select",
		label: "Select box",
		description:
			"Select the current benchmark box for per-box board/findings. Call before board/findings tools when working on a specific unique_code.",
		parameters: Type.Object({ code: Type.String({ description: "unique_code, e.g. a-03" }) }),
		async execute(_id, params, _signal, _onUpdate) {
			const code = params.code.trim();
			if (!code) return toolResult("box_select failed: code is required", {}, true);
			try {
				mkdirSync(BOX_BASE, { recursive: true });
				writeFileSync(join(BOX_BASE, ".current-box"), code, "utf8");
				const board = join(BOX_BASE, "teams", code, ".pi-board");
				mkdirSync(board, { recursive: true });
				process.env.PI_BOARD_DIR = board;
				process.env.PI_FINDINGS_DB = join(BOX_BASE, "teams", code, "findings.db");
			} catch (error) {
				return toolResult(`box_select failed: ${String(error)}`, {}, true);
			}
			process.env.PI_BOX_CODE = code;
			return toolResult(`selected box ${code}; board/findings now target teams/${code}/`);
		},
	});

	pi.registerTool({
		name: "board_family",
		label: "Board family",
		description: "Show/set the structural family for this box (e.g. web.ssti.flask).",
		parameters: Type.Object({
			family: Type.Optional(Type.String()),
			clear: Type.Optional(Type.Boolean()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["family"];
				if (params.clear) args.push("--clear");
				else if (params.family) args.push(params.family);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`board_family failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "board_playbook",
		label: "Board playbook",
		description: "Show/set a reusable playbook for this family. Keep it short: steps, verification, pitfalls.",
		parameters: Type.Object({
			text: Type.Optional(Type.String()),
			file: Type.Optional(Type.String()),
			clear: Type.Optional(Type.Boolean()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["playbook"];
				if (params.clear) args.push("--clear");
				else if (params.file) args.push("--file", params.file);
				else if (params.text) args.push(params.text);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`board_playbook failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "board_fingerprint",
		label: "Board fingerprint",
		description: "Show the structural fingerprint (category/surface/tech/primitives/oracle/entrypoints) and optionally rebuild it.",
		parameters: Type.Object({ rebuild: Type.Optional(Type.Boolean()) }),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["fingerprint"];
				if (params.rebuild) args.push("--rebuild");
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`board_fingerprint failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "board_similar",
		label: "Similar boxes",
		description: "Find structurally similar past boards/findings and return their family + playbook.",
		parameters: Type.Object({
			limit: Type.Optional(Type.Number()),
			box: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args: string[] = [];
				if (params.limit) args.push("--limit", String(params.limit));
				if (params.box) args.push("--box", params.box);
				return toolResult(runFingerprint(ctx, args));
			} catch (error) {
				return toolResult(`board_similar failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "board_summary",
		label: "Board summary",
		description:
			"Show the durable memory/idea board for this workspace. Use at the start of a task and after a long tool sequence.",
		parameters: Type.Object({}),
		async execute(_toolCallId, _params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["summary"]));
			} catch (error) {
				return toolResult(`board_summary failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "memory_list",
		label: "List memory",
		description: "List durable memory entries (facts, evidence, failures, hints, constraints).",
		parameters: Type.Object({
			kind: Type.Optional(memoryKindParam()),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["memory", "list"];
				if (params.kind) args.push("--kind", params.kind);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`memory_list failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "memory_add",
		label: "Add memory",
		description:
			"Add one durable memory entry with title/summary/evidence. Snapshots show title+summary; evidence is only shown by memory_show. Use for confirmed facts, evidence, failure boundaries, hints, or constraints; not for action logs. Cap: 12 entries.",
		parameters: Type.Object({
			kind: memoryKindParam(),
			title: Type.Optional(Type.String({ description: "Short label, <=200 chars" })),
			summary: Type.Optional(Type.String({ description: "Durable compact statement; shown in snapshots" })),
			content: Type.Optional(Type.String({ description: "v1 alias for summary" })),
			evidence: Type.Optional(Type.String({ description: "Full evidence doc; shown only by memory_show" })),
			refs: Type.Optional(Type.Array(Type.String())),
			source: Type.Optional(Type.String()),
			upsert: Type.Optional(Type.Boolean({ description: "update by title/summary; evict an old note if full" })),
			supports: Type.Optional(Type.Array(Type.String(), { description: "idea ids this fact supports (edge)" })),
			mode: Type.Optional(Type.String({ description: "candidate (default for fact/evidence/failure) or direct" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				if (!params.summary && !params.content) return toolResult("memory_add rejected: summary/content is required", {}, false);
				const directKind = params.kind === "note" || params.kind === "hint" || params.kind === "constraint";
				const mode = (params.mode ?? (directKind ? "direct" : "candidate")).toLowerCase();
				if (mode === "candidate") {
					const cargs = ["candidate", "add", "--kind", "memory", "--mkind", params.kind,
						`--summary=${params.summary ?? params.content}`, "--worker", workerName()];
					const title = clipTitle(params.title);
					if (title) cargs.push(`--title=${title}`);
					if (params.evidence) cargs.push(`--evidence=${params.evidence}`);
					if (params.refs) cargs.push(...refsArgs(params.refs));
					if (params.supports) cargs.push("--supports", ...params.supports);
					if (params.source) cargs.push("--source", params.source);
					return toolResult(runBoard(ctx, cargs));
				}
				const args = ["memory", "add", "--kind", params.kind, `--summary=${params.summary ?? params.content}`];
				if (params.upsert) args.push("--upsert");
				const title = clipTitle(params.title);
				if (title) args.push(`--title=${title}`);
				if (params.evidence) args.push(`--evidence=${params.evidence}`);
				if (params.refs) args.push(...refsArgs(params.refs));
				if (params.supports) args.push("--supports", ...params.supports);
				args.push("--source", params.source || "agent");
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return boardToolError("memory_add rejected", error);
			}
		},
	});

	pi.registerTool({
		name: "memory_update",
		label: "Update memory",
		description:
			"Update/merge one memory entry by id or unique prefix. Prefer this over adding a near-duplicate.",
		parameters: Type.Object({
			entry_id: Type.String(),
			kind: Type.Optional(memoryKindParam()),
			title: Type.Optional(Type.String()),
			summary: Type.Optional(Type.String()),
			content: Type.Optional(Type.String({ description: "v1 alias for summary" })),
			evidence: Type.Optional(Type.String()),
			refs: Type.Optional(Type.Array(Type.String())),
			source: Type.Optional(Type.String()),
			supports: Type.Optional(Type.Array(Type.String(), { description: "replace supported idea ids" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["memory", "update", params.entry_id];
				if (params.kind) args.push("--kind", params.kind);
				if (params.title !== undefined) {
					const title = clipTitle(params.title);
					if (title !== undefined) args.push(`--title=${title}`);
				}
				if (params.summary !== undefined || params.content !== undefined) args.push(`--summary=${params.summary ?? params.content}`);
				if (params.evidence !== undefined) args.push(`--evidence=${params.evidence}`);
				if (params.refs) args.push(...refsArgs(params.refs));
				if (params.supports) args.push("--supports", ...params.supports);
				if (params.source) args.push("--source", params.source);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return boardToolError("memory_update rejected", error);
			}
		},
	});

	pi.registerTool({
		name: "memory_show",
		label: "Show memory",
		description: "Show one memory entry: title, summary, full evidence doc, refs, source.",
		parameters: Type.Object({ entry_id: Type.String() }),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["memory", "show", params.entry_id]));
			} catch (error) {
				return toolResult(`memory_show failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "memory_delete",
		label: "Delete memory",
		description: "Delete a duplicate, stale, or superseded memory entry by id/prefix.",
		parameters: Type.Object({ entry_id: Type.String() }),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["memory", "delete", params.entry_id]));
			} catch (error) {
				return toolResult(`memory_delete failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_list",
		label: "List ideas",
		description: "List current attack hypotheses and their status.",
		parameters: Type.Object({
			status: Type.Optional(ideaStatusParam()),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["idea", "list"];
				if (params.status) args.push("--status", params.status);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`idea_list failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_search",
		label: "Search ideas",
		description:
			"Search attack hypotheses by keyword before retrying a vector, to avoid duplicate work.",
		parameters: Type.Object({ query: Type.String() }),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["idea", "search", `--query=${params.query}`]));
			} catch (error) {
				return toolResult(`idea_search failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_add",
		label: "Add idea",
		description:
			"Add one concrete, testable attack hypothesis (not an action log). Cap: 8 ideas.",
		parameters: Type.Object({
			content: Type.String(),
			status: Type.Optional(ideaStatusParam()),
			result: Type.Optional(Type.String()),
			refs: Type.Optional(Type.Array(Type.String())),
			upsert: Type.Optional(Type.Boolean({ description: "update by content; evict skipped/failed if full" })),
			from: Type.Optional(Type.Array(Type.String(), { description: "memory ids this idea is based on (edge)" })),
			mode: Type.Optional(Type.String({ description: "candidate (default) or direct" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				const mode = (params.mode ?? "candidate").toLowerCase();
				if (mode === "candidate") {
					const cargs = ["candidate", "add", "--kind", "idea", `--content=${params.content}`, "--worker", workerName()];
					if (params.status) cargs.push("--idea-status", params.status);
					if (params.result !== undefined) cargs.push(`--result=${params.result}`);
					if (params.refs) cargs.push(...refsArgs(params.refs));
					if (params.from) cargs.push("--from", ...params.from);
					return toolResult(runBoard(ctx, cargs));
				}
				const args = ["idea", "add", `--content=${params.content}`];
				if (params.upsert) args.push("--upsert");
				if (params.status) args.push("--status", params.status);
				if (params.result !== undefined) args.push(`--result=${params.result}`);
				if (params.refs) args.push(...refsArgs(params.refs));
				if (params.from) args.push("--from", ...params.from);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`idea_add failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_update",
		label: "Update idea",
		description:
			"Move an idea through pending/testing/verified/failed/skipped. verified and failed require a result/evidence summary.",
		parameters: Type.Object({
			idea_id: Type.String(),
			status: Type.Optional(ideaStatusParam()),
			result: Type.Optional(Type.String()),
			refs: Type.Optional(Type.Array(Type.String())),
			from: Type.Optional(Type.Array(Type.String(), { description: "replace source memory ids" })),
		}),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["idea", "update", params.idea_id];
				if (params.status) args.push("--status", params.status);
				if (params.result !== undefined) args.push(`--result=${params.result}`);
				if (params.refs) args.push(...refsArgs(params.refs));
				if (params.from) args.push("--from", ...params.from);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`idea_update failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_claim",
		label: "Claim idea",
		description: "Claim one idea with a worker name and TTL. Fails if another live worker owns it.",
		parameters: Type.Object({
			idea_id: Type.String(),
			worker: Type.Optional(Type.String({ description: "defaults to TEAM_WORKER_JOB/ROLE" })),
			ttl: Type.Optional(Type.Number()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["idea", "claim", params.idea_id, "--worker", workerName(params.worker)];
				if (params.ttl) args.push("--ttl", String(params.ttl));
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`idea_claim failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_heartbeat",
		label: "Heartbeat idea",
		description: "Refresh the claim lease for an idea.",
		parameters: Type.Object({ idea_id: Type.String(), worker: Type.Optional(Type.String()) }),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["idea", "heartbeat", params.idea_id, "--worker", workerName(params.worker)]));
			} catch (error) {
				return toolResult(`idea_heartbeat failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_release",
		label: "Release idea",
		description: "Release a claimed idea back to pending.",
		parameters: Type.Object({ idea_id: Type.String(), worker: Type.Optional(Type.String()) }),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["idea", "release", params.idea_id, "--worker", workerName(params.worker)]));
			} catch (error) {
				return toolResult(`idea_release failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_conclude",
		label: "Conclude idea",
		description: "Close a claimed idea as verified/failed/skipped with evidence; clears the lease.",
		parameters: Type.Object({
			idea_id: Type.String(),
			worker: Type.Optional(Type.String()),
			status: Type.Union([Type.Literal("verified"), Type.Literal("failed"), Type.Literal("skipped")]),
			result: Type.String(),
			to_fact: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["idea", "conclude", params.idea_id, "--worker", workerName(params.worker), "--status", params.status, "--result", params.result];
				if (params.to_fact) args.push("--to-fact", params.to_fact);
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`idea_conclude failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "board_handoff",
		label: "Board handoff",
		description: "Show/set/auto/clear the one-screen handoff for the next worker (<=120 chars recommended).",
		parameters: Type.Object({
			text: Type.Optional(Type.String({ description: "set the handoff text" })),
			auto: Type.Optional(Type.Boolean({ description: "generate deterministically from board state" })),
			clear: Type.Optional(Type.Boolean()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				if (params.clear) return toolResult(runBoard(ctx, ["handoff", "clear"]));
				if (params.auto) return toolResult(runBoard(ctx, ["handoff", "auto"]));
				if (params.text) return toolResult(runBoard(ctx, ["handoff", "set", "--text", params.text, "--source", "agent"]));
				return toolResult(runBoard(ctx, ["handoff", "show"]));
			} catch (error) {
				return toolResult(`board_handoff failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "board_complete",
		label: "Board complete",
		description: "Mark the board goal complete with evidence, or clear it.",
		parameters: Type.Object({
			description: Type.Optional(Type.String()),
			from: Type.Optional(Type.Array(Type.String())),
			force: Type.Optional(Type.Boolean()),
			clear: Type.Optional(Type.Boolean()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["complete"];
				if (params.clear) args.push("--clear");
				else {
					if (!params.description) return toolResult("board_complete failed: description is required", {}, true);
					args.push("--description", params.description);
					if (params.from && params.from.length > 0) args.push("--from", ...params.from);
					if (params.force) args.push("--force");
				}
				return toolResult(runBoard(ctx, args));
			} catch (error) {
				return toolResult(`board_complete failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});

	pi.registerTool({
		name: "idea_delete",
		label: "Delete idea",
		description: "Delete a duplicate, stale, or superseded idea by id/prefix.",
		parameters: Type.Object({ idea_id: Type.String() }),
		async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
			try {
				return toolResult(runBoard(ctx, ["idea", "delete", params.idea_id]));
			} catch (error) {
				return toolResult(`idea_delete failed: ${boardErrorText(error)}`, {}, true);
			}
		},
	});
}
