/**
 * history-search: 历史会话快搜（带命中片段）。
 *
 * 用途：在 pi 里直接检索过去所有会话（跨项目目录），看到命中在会话里的
 * 上下文片段，回车切到那个会话继续。
 *
 * 入口：
 *   /history              打开最近会话窗口
 *   /history <关键词>     预填查询，支持：
 *                           foo bar      空格分词，全部命中
 *                           "foo bar"    短语（整体当成一个词）
 *                           re:正则      正则（大小写不敏感）
 *
 * 说明：pi 自带 `/resume` / `pi --resume` 的会话选择器也能全文搜索，
 * 也可在 keybindings.json 里把 `app.session.resume` 绑到 ctrl+r。
 * 这个扩展额外提供：跨目录默认搜索、命中片段、相关度排序。
 *
 * 关闭：HISTORY_SEARCH=off
 */
import type { ExtensionAPI, SessionInfo, Theme } from "@earendil-works/pi-coding-agent";
import { SessionManager } from "@earendil-works/pi-coding-agent";
import {
	Input,
	matchesKey,
	truncateToWidth,
	type Component,
	type Focusable,
	type KeybindingsManager,
	type TUI,
} from "@earendil-works/pi-tui";

type Hit = { session: SessionInfo; score: number };

const CACHE_MS = 8_000;
let cache: { at: number; sessions: SessionInfo[] } | null = null;

async function loadSessions(force = false): Promise<SessionInfo[]> {
	const now = Date.now();
	if (!force && cache && now - cache.at < CACHE_MS) return cache.sessions;
	const sessions = await SessionManager.listAll();
	cache = { at: now, sessions };
	return sessions;
}

const lowerCache = new WeakMap<SessionInfo, string>();
function lowerText(session: SessionInfo): string {
	let value = lowerCache.get(session);
	if (value === undefined) {
		value = session.allMessagesText.toLowerCase();
		lowerCache.set(session, value);
	}
	return value;
}

type Term = { value: string; phrase: boolean };
type Parsed = { terms: Term[]; regex: RegExp | null; error?: string };

function parseQuery(query: string): Parsed {
	const trimmed = query.trim();
	if (!trimmed) return { terms: [], regex: null };
	if (trimmed.toLowerCase().startsWith("re:")) {
		const pattern = trimmed.slice(3).trim();
		if (!pattern) return { terms: [], regex: null, error: "空正则" };
		try {
			return { terms: [], regex: new RegExp(pattern, "i") };
		} catch (error) {
			return { terms: [], regex: null, error: error instanceof Error ? error.message : String(error) };
		}
	}

	const terms: Term[] = [];
	let buffer = "";
	let inQuote = false;
	const flush = () => {
		const value = buffer.trim().toLowerCase();
		if (value) terms.push({ value, phrase: inQuote });
		buffer = "";
	};
	for (const char of trimmed) {
		if (char === '"') {
			flush();
			inQuote = !inQuote;
			continue;
		}
		if (!inQuote && /\s/.test(char)) {
			flush();
			continue;
		}
		buffer += char;
	}
	flush();
	return { terms, regex: null };
}

function scoreSession(session: SessionInfo, parsed: Parsed): number | undefined {
	const name = (session.name ?? "").toLowerCase();
	const cwd = session.cwd.toLowerCase();
	const id = session.id.toLowerCase();

	if (parsed.regex) {
		const re = parsed.regex;
		if (name && re.test(session.name ?? "")) return 4000;
		if (re.test(id) || re.test(cwd)) return 2000;
		if (re.test(session.allMessagesText)) return 1000;
		return undefined;
	}

	if (parsed.terms.length === 0) return 0;

	let score = 0;
	const messages = lowerText(session);
	for (const term of parsed.terms) {
		const value = term.value;
		if (name.includes(value)) score += term.phrase ? 1200 : 1000;
		else if (cwd.includes(value)) score += 400;
		else if (id.includes(value)) score += 250;
		else if (messages.includes(value)) score += term.phrase ? 150 : 100;
		else return undefined;
	}
	return score;
}

function search(sessions: SessionInfo[], parsed: Parsed): Hit[] {
	const hits: Hit[] = [];
	for (const session of sessions) {
		const score = scoreSession(session, parsed);
		if (score !== undefined) hits.push({ session, score });
	}
	hits.sort((a, b) => b.score - a.score || b.session.modified.getTime() - a.session.modified.getTime());
	return hits;
}

function escapeRegExp(text: string): string {
	return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function collapse(text: string): string {
	return text
		.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
		.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")
		.replace(/\x1b[()][A-Za-z0-9]/g, "")
		.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
		.replace(/\s+/g, " ")
		.trim();
}

/** 命中的上下文片段（纯文本，含省略号），供渲染时高亮。 */
function snippet(session: SessionInfo, parsed: Parsed): string {
	const raw = session.allMessagesText;
	if (!raw) return collapse(session.firstMessage).slice(0, 160);
	let index = -1;
	let length = 0;
	if (parsed.regex) {
		const match = parsed.regex.exec(raw);
		if (match) {
			index = match.index;
			length = match[0].length;
		}
	} else {
		const haystack = raw.toLowerCase();
		const needles = parsed.terms.map((term) => term.value).sort((a, b) => b.length - a.length);
		for (const needle of needles) {
			const found = haystack.indexOf(needle);
			if (found >= 0 && (index < 0 || found < index)) {
				index = found;
				length = needle.length;
			}
		}
	}
	if (index < 0) return collapse(session.firstMessage).slice(0, 160);
	const start = Math.max(0, index - 70);
	const end = Math.min(raw.length, index + length + 110);
	const body = collapse(raw.slice(start, end));
	return `${start > 0 ? "…" : ""}${body}${end < raw.length ? "…" : ""}`;
}

function highlight(text: string, parsed: Parsed, theme: Theme): string {
	const patterns: string[] = [];
	if (parsed.regex) patterns.push(parsed.regex.source);
	else for (const term of parsed.terms) patterns.push(escapeRegExp(term.value));
	if (patterns.length === 0) return theme.fg("dim", text);

	let regex: RegExp;
	try {
		regex = new RegExp(`(${patterns.join("|")})`, "gi");
	} catch {
		return theme.fg("dim", text);
	}
	let out = "";
	let last = 0;
	for (const match of text.matchAll(regex)) {
		const index = match.index ?? 0;
		if (index > last) out += theme.fg("dim", text.slice(last, index));
		out += theme.fg("accent", match[0]);
		last = index + match[0].length;
	}
	if (last < text.length) out += theme.fg("dim", text.slice(last));
	return out;
}

function homeDir(): string {
	return (process.env.USERPROFILE || process.env.HOME || "").replace(/[\\/]+$/, "");
}

function displayPath(cwd: string): string {
	const home = homeDir();
	if (home && cwd.toLowerCase().startsWith(home.toLowerCase())) return `~${cwd.slice(home.length)}`;
	return cwd;
}

function pad(value: number): string {
	return String(value).padStart(2, "0");
}

function formatDate(date: Date): string {
	return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function titleOf(session: SessionInfo): string {
	const name = collapse(session.name ?? "");
	if (name) return name;
	const first = collapse(session.firstMessage);
	return first || "(无消息)";
}

class HistoryPicker implements Component, Focusable {
	private readonly input: Input;
	private readonly sessions: SessionInfo[];
	private readonly currentPath: string | undefined;
	private hits: Hit[] = [];
	private parsed: Parsed = { tokens: [], phrase: null, regex: null };
	private readonly done: (result: string | undefined) => void;
	private readonly tui: TUI;
	private readonly theme: Theme;
	private readonly keybindings: KeybindingsManager;
	private selected = 0;
	private queryError: string | undefined;
	private cachedWidth: number | undefined;
	private cachedLines: string[] | undefined;
	private _focused = false;

	constructor(
		tui: TUI,
		theme: Theme,
		keybindings: KeybindingsManager,
		sessions: SessionInfo[],
		initial: string,
		currentPath: string | undefined,
		done: (result: string | undefined) => void,
	) {
		this.tui = tui;
		this.theme = theme;
		this.keybindings = keybindings;
		this.sessions = sessions;
		this.currentPath = currentPath;
		this.done = done;
		this.input = new Input({ prompt: "搜索: ", placeholder: "关键词 / \"短语\" / re:正则 / 留空=最近" });
		if (initial) this.input.setValue(initial);
		this.input.focused = true;
		this.refresh();
	}

	get focused(): boolean {
		return this._focused;
	}

	set focused(value: boolean) {
		this._focused = value;
		this.input.focused = value;
	}

	invalidate(): void {
		this.cachedWidth = undefined;
		this.cachedLines = undefined;
	}

	private refresh(): void {
		this.parsed = parseQuery(this.input.getValue());
		this.queryError = this.parsed.error;
		this.hits = this.parsed.error ? [] : search(this.sessions, this.parsed);
		this.selected = Math.max(0, Math.min(this.selected, this.hits.length - 1));
		this.invalidate();
	}

	private move(delta: number): void {
		if (this.hits.length === 0) return;
		this.selected = (this.selected + delta + this.hits.length) % this.hits.length;
		this.invalidate();
		this.tui.requestRender();
	}

	handleInput(data: string): void {
		if (this.keybindings.matches(data, "tui.select.up")) {
			this.move(-1);
			return;
		}
		if (this.keybindings.matches(data, "tui.select.down")) {
			this.move(1);
			return;
		}
		if (this.keybindings.matches(data, "tui.select.pageUp")) {
			this.move(-6);
			return;
		}
		if (this.keybindings.matches(data, "tui.select.pageDown")) {
			this.move(6);
			return;
		}
		if (this.keybindings.matches(data, "tui.select.confirm")) {
			const hit = this.hits[this.selected];
			this.done(hit?.session.path);
			return;
		}
		if (this.keybindings.matches(data, "tui.select.cancel") || matchesKey(data, "ctrl+r")) {
			this.done(undefined);
			return;
		}
		const before = this.input.getValue();
		this.input.handleInput(data);
		if (this.input.getValue() !== before) {
			this.selected = 0;
			this.refresh();
			this.tui.requestRender();
		}
	}

	private rowLines(hit: Hit, isSelected: boolean, width: number): string[] {
		const theme = this.theme;
		const session = hit.session;
		const marker = isSelected ? theme.fg("accent", "▸ ") : "  ";
		const title = theme.fg(isSelected ? "accent" : "text", titleOf(session));
		const meta = theme.fg(
			"dim",
			`${session.path === this.currentPath ? "当前 · " : ""}${formatDate(session.modified)} · ${session.messageCount} 条 · ${displayPath(session.cwd)}`,
		);
		const line1 = truncateToWidth(`${marker}${title}  ${meta}`, width);
		const snippetText = snippet(session, this.parsed);
		const line2 = truncateToWidth(`   ${snippetText ? highlight(snippetText, this.parsed, theme) : theme.fg("dim", "(无文本消息)")}`, width);
		return [line1, line2];
	}

	render(width: number): string[] {
		if (this.cachedLines && this.cachedWidth === width) return this.cachedLines;
		const theme = this.theme;
		const rows = Math.max(3, Math.min(12, Math.floor((this.tui.terminal.rows * 0.85 - 6) / 2)));
		const lines: string[] = [];

		const count = this.queryError
			? theme.fg("error", `正则错误: ${this.queryError.slice(0, 48)}`)
			: theme.fg("muted", `${this.hits.length} 条`);
		lines.push(
			truncateToWidth(
				`${theme.bold(theme.fg("accent", "历史会话"))}  ${count}  ${theme.fg("dim", "Enter 打开 · Esc 关闭 · ↑↓ 选择")}`,
				width,
			),
		);
		for (const line of this.input.render(width)) lines.push(line);
		lines.push(theme.fg("dim", "─".repeat(Math.max(1, Math.min(width, 120)))));

		if (this.hits.length === 0) {
			const message = this.queryError
				? "正则语法错误，改一下查询"
				: this.parsed.terms.length || this.parsed.regex
					? "没有匹配的历史会话"
					: "还没有历史会话";
			lines.push(theme.fg("muted", `  ${message}（共 ${this.sessions.length} 个会话，已搜索所有项目目录）`));
			lines.push(theme.fg("dim", "  re: 前缀可写正则；留空显示最近会话"));
		} else {
			const start = Math.max(0, Math.min(this.selected - Math.floor(rows / 2), this.hits.length - rows));
			const end = Math.min(start + rows, this.hits.length);
			for (let index = start; index < end; index += 1) {
				lines.push(...this.rowLines(this.hits[index], index === this.selected, width));
			}
			if (this.hits.length > rows) {
				lines.push(theme.fg("dim", `  (${this.selected + 1}/${this.hits.length})`));
			}
		}

		this.cachedWidth = width;
		this.cachedLines = lines;
		return lines;
	}
}

export default function (pi: ExtensionAPI) {
	if ((process.env.HISTORY_SEARCH ?? "on").toLowerCase() === "off") return;

	// 进入 pi 时在页脚留一个入口提示，输入框里随时可按 Ctrl+R。
	pi.on("session_start", (_event, ctx) => {
		if (ctx.mode !== "tui") return;
		ctx.ui.setStatus("history-search", "Ctrl+R 历史 · /history 跨盘");
	});

	pi.registerCommand("history", {
		description: "全文搜索历史会话（跨项目，带命中片段，回车切换）",
		handler: async (args, ctx) => {
			if (ctx.mode !== "tui") {
				ctx.ui.notify("/history 需要交互模式", "error");
				return;
			}
			let sessions: SessionInfo[];
			try {
				sessions = await loadSessions();
			} catch (error) {
				ctx.ui.notify(`读取历史会话失败: ${error instanceof Error ? error.message : String(error)}`, "error");
				return;
			}
			if (sessions.length === 0) {
				ctx.ui.notify("还没有历史会话", "info");
				return;
			}

			const chosen = await ctx.ui.custom<string | undefined>(
				(tui, theme, keybindings, done) =>
					new HistoryPicker(tui, theme, keybindings, sessions, args.trim(), ctx.sessionManager.getSessionFile(), done),
				{
					overlay: true,
					overlayOptions: {
						anchor: "center",
						width: "92%",
						minWidth: 60,
						maxHeight: "85%",
						margin: 1,
					},
					blocked: { kind: "question", message: "搜索历史会话" },
				},
			);
			if (!chosen) return;

			try {
				await ctx.switchSession(chosen, {
					withSession: async (next) => {
						next.ui.notify("已切换到选中的历史会话", "info");
					},
				});
			} catch (error) {
				ctx.ui.notify(`切换会话失败: ${error instanceof Error ? error.message : String(error)}`, "error");
			}
		},
	});
}
