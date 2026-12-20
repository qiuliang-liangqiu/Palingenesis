/**
 * Compact Guard — bounded, validated context checkpoints.
 *
 * Why: long benchmark runs compact repeatedly; forcing "preserve all existing
 * information" made summaries huge, hit the model output-token cap, and drop
 * Next Steps / Critical Context.  This extension replaces default compaction
 * with a short, front-loaded summary generated using the active model:
 *
 *   - Next Steps + Critical Context first (tail loss cannot erase them)
 *   - no full challenge tables / raw logs; point to on-disk notes and files
 *   - hard character cap, reasoning off, small maxTokens
 *   - validate required headings + stopReason before returning the summary
 *   - retry once shorter; if still bad, fall back to a deterministic summary
 *     built from /work state files (never inject a truncated summary)
 */
import fs from "node:fs";
import path from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { convertToLlm, serializeConversation } from "@earendil-works/pi-coding-agent";

const WORK = (process.env.TBENCH_WORK_DIR || "/work").trim();
const STATE_PATH = path.join(WORK, ".tbench-state.json");
const NOTES_PATH = path.join(WORK, "notes.md");
const MAX_SUMMARY_CHARS = 6500;

const SUMMARY_SYSTEM = `You are a context checkpoint summarizer for an autonomous coding/security agent.
Output ONLY the markdown checkpoint. Be terse, factual, and operational. Never invent facts, flags, addresses, scores, or tool results.`;

function extractText(resp: any): string {
	const content = Array.isArray(resp?.content) ? resp.content : [];
	return content
		.filter((b: any) => b && b.type === "text" && typeof b.text === "string")
		.map((b: any) => b.text)
		.join("\n")
		.trim();
}

export function sanitizeSummary(text: string): string {
	let s = String(text || "").trim();
	// Strip accidental outer code fences/wrappers.
	s = s.replace(/^```(?:markdown|md)?\s*\n/i, "").replace(/\n```\s*$/i, "").trim();
	const start = s.search(/^##\s+Next Steps\b/m);
	if (start > 0) s = s.slice(start).trim();
	return s;
}

export function summaryValid(s: string): boolean {
	if (!s || s.length < 80 || s.length > MAX_SUMMARY_CHARS + 1500) return false;
	const need = ["## Next Steps", "## Critical Context", "## Goal", "## Progress"];
	return need.every((h) => new RegExp("^" + h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b", "m").test(s));
}

function buildPrompt(
	conversationText: string,
	previousSummary: string | undefined,
	customInstructions: string | undefined,
	targetChars: number,
): string {
	const prev = previousSummary
		? `\n<previous-summary>\n${previousSummary.slice(-14000)}\n</previous-summary>\n\nCondense the previous summary into the new checkpoint; drop completed boxes and stale addresses. Do not copy it verbatim.\n`
		: "";
	const extra = customInstructions ? `\nAdditional focus from the user: ${customInstructions}\n` : "";
	return `Create a compact continuation checkpoint for another LLM.

HARD LIMITS:
- Output ONLY markdown, total length <= ${targetChars} characters.
- Put "## Next Steps" FIRST, then "## Critical Context", then "## Goal", "## Progress" (Done / In Progress / Blocked), "## Constraints & Preferences", "## Key Decisions".
- Do NOT reproduce full challenge tables, raw logs, long file dumps, or completed/low-value work. Summarize only active/open boxes and blockers.
- Point to files for details instead of copying them: /work/notes.md, /work/teams/<code>/{facts,tried,candidates}.md, /work/.tbench-state.json.
- Preserve exact challenge codes, current addresses (container_addr), file paths, commands and errors only when needed for the immediate next action.
- Target IP/port may rotate between boots: trust the latest container_addr; mark old triage.txt addresses as stale/UNKNOWN instead of repeating them.
- Never invent facts, flags, scores, test results, or tool output. If something is uncertain or unverified, write UNKNOWN and say what to re-check.
- Keep every section concise; omit anything that is not needed to continue safely and productively.${extra}

<conversation>
${conversationText}
</conversation>
${prev}
Now write the checkpoint with "## Next Steps" first and total <= ${targetChars} characters:`;
}

function readTail(p: string, maxChars: number): string {
	try {
		const st = fs.statSync(p);
		const start = Math.max(0, st.size - maxChars);
		const buf = Buffer.alloc(st.size - start);
		const fd = fs.openSync(p, "r");
		try {
			fs.readSync(fd, buf, 0, buf.length, start);
		} finally {
			fs.closeSync(fd);
		}
		return buf.toString("utf8");
	} catch {
		return "";
	}
}

export function buildFallbackSummary(): string | null {
	let state: any = null;
	try {
		state = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
	} catch {
		state = null;
	}
	const notesTail = readTail(NOTES_PATH, 1800).trim();
	if (!state && !notesTail) return null;

	const lines: string[] = [];
	lines.push("## Next Steps");
	lines.push("1. Read `/work/notes.md` and the active `/work/teams/<code>/` files (`facts.md`, `tried.md`, `candidates.md`) before acting.");
	lines.push("2. Re-check `run_status` / current `container_addr`; old `triage.txt` IPs may be stale after a reboot/IP rotation.");
	lines.push("3. Continue only with verified facts; re-probe any UNKNOWN state before submitting or closing.");
	lines.push("");
	lines.push("## Critical Context");
	if (state) {
		const catalog = state.catalog && typeof state.catalog === "object" ? state.catalog : {};
		const open: string[] = Array.isArray(state.owned) ? state.owned : [];
		const addrs = state.addrs && typeof state.addrs === "object" ? state.addrs : {};
		lines.push(`- State file: \`${STATE_PATH}\`; solved count=${Array.isArray(state.correct) ? state.correct.length : 0}; tracked score=${Number(state.score) || 0}.`);
		if (open.length === 0) lines.push("- Open boxes: none.");
		for (const code of open.slice(0, 12)) {
			const cat = catalog[code] || {};
			const fl = state.flags && typeof state.flags[code] === "number" ? state.flags[code] : 0;
			const total = Number(cat.flag_total || cat.total_flags || 0);
			const addr = Array.isArray(addrs[code]) ? addrs[code].join(", ") : "";
			lines.push(`- ${code}: flags=${fl}/${total || "?"}; addr=${addr || "UNKNOWN (check run_status)"}; next=inspect /work/teams/${code}/.`);
		}
	} else {
		lines.push("- State file not found; use /work/notes.md as the source of truth.");
	}
	if (notesTail) {
		const room = Math.max(300, 3600 - lines.join("\n").length);
		lines.push("- Recent notes.md tail (verbatim, may contain stale IPs/candidates — verify before use):");
		lines.push("```");
		lines.push(notesTail.slice(-room));
		lines.push("```");
	}
	lines.push("");
	lines.push("## Goal");
	lines.push("Continue the active benchmark task and maximize score using the current on-disk state.");
	lines.push("");
	lines.push("## Progress");
	lines.push("### Done");
	lines.push("- See `/work/notes.md` and `/work/teams/<code>/` for the full history.");
	lines.push("### In Progress");
	lines.push("- Active boxes listed under Critical Context.");
	lines.push("### Blocked");
	lines.push("- Re-verify anything marked UNKNOWN.");
	lines.push("");
	lines.push("## Constraints & Preferences");
	lines.push("- Only read the assigned box directory for worker tasks; never trust cross-box candidates.");
	lines.push("- Never invent flags or claim tool results that did not happen.");
	lines.push("- Trust the current `container_addr` over stale triage/facts addresses.");
	lines.push("");
	lines.push("## Key Decisions");
	lines.push("- Keep durable state in `/work/notes.md` and `/work/teams/<code>/`; compact checkpoints are pointers, not copies.");
	const out = lines.join("\n").trim();
	return out.length <= MAX_SUMMARY_CHARS ? out : out.slice(0, MAX_SUMMARY_CHARS);
}

export default function (pi: ExtensionAPI) {
	pi.on("session_before_compact", async (event, ctx) => {
		const { preparation, customInstructions, signal } = event;
		const model = ctx.model;
		if (!model || signal?.aborted) return;
		try {
			const allMessages = [
				...(preparation.messagesToSummarize || []),
				...(preparation.turnPrefixMessages || []),
			];
			let conversationText = "";
			try {
				conversationText = serializeConversation(convertToLlm(allMessages));
			} catch {
				conversationText = allMessages.map((m: any) => JSON.stringify(m)).join("\n").slice(-120000);
			}
			// Keep compaction input bounded; the tail carries the most recent state.
			if (conversationText.length > 120000) conversationText = conversationText.slice(-120000);

			let chosen = "";
			let chosenUsage: any;
			const attempts = [
				{ target: 5000, maxTokens: 2600, temperature: 0.15 },
				{ target: 2400, maxTokens: 1500, temperature: 0.05 },
			];
			for (const attempt of attempts) {
				if (signal?.aborted) return { cancel: true };
				const prompt = buildPrompt(conversationText, preparation.previousSummary, customInstructions, attempt.target);
				let resp: any;
				try {
					const stream = ctx.modelRegistry.streamSimple(
						model,
						{
							systemPrompt: SUMMARY_SYSTEM,
							messages: [{ role: "user", content: [{ type: "text", text: prompt }], timestamp: Date.now() }],
						},
						{
							maxTokens: attempt.maxTokens,
							temperature: attempt.temperature,
							reasoning: "off",
							signal,
							cacheRetention: "none",
						},
					);
					resp = await stream.result();
				} catch {
					continue;
				}
				if (!resp || resp.stopReason === "error" || resp.stopReason === "aborted") continue;
				if (resp.stopReason === "length") continue; // never persist a truncated summary
				const text = sanitizeSummary(extractText(resp));
				if (!summaryValid(text)) continue;
				chosen = text;
				chosenUsage = resp.usage;
				break;
			}

			if (chosen) {
				return {
					compaction: {
						summary: chosen,
						firstKeptEntryId: preparation.firstKeptEntryId,
						tokensBefore: preparation.tokensBefore,
						usage: chosenUsage,
					},
				};
			}
			const fallback = buildFallbackSummary();
			if (fallback) {
				return {
					compaction: {
						summary: fallback,
						firstKeptEntryId: preparation.firstKeptEntryId,
						tokensBefore: preparation.tokensBefore,
					},
				};
			}
		} catch {
			/* fall through to pi's default compaction */
		}
	});
}
