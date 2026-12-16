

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
 * recall: keyword + TF-IDF experience search over boards, traces, findings and notes.
 *
 * Backed by ~/.pi/agent/bin/recall.py. The "vector" is local TF-IDF
 * (Latin words + Chinese bigrams), not an embedding model.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_RECALL_PYTHON);
const SCRIPT = process.env.PI_RECALL_SCRIPT?.trim() || join(PI_ROOT, "bin", "recall.py");
const ROOT = process.env.PI_RECALL_ROOT?.trim() || PI_ROOT;

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (
		(anyError?.stderr ? String(anyError.stderr).trim() : "") ||
		(anyError?.stdout ? String(anyError.stdout).trim() : "") ||
		anyError?.message ||
		String(error)
	);
}

function runRecall(args: string[]): string {
	if (!existsSync(SCRIPT)) throw new Error(`recall.py not found: ${SCRIPT}`);
	return execFileSync(PYTHON, [SCRIPT, "--root", ROOT, ...args], {
		encoding: "utf8",
		timeout: 20_000,
		windowsHide: true,
		env: process.env,
	}).trim();
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "experience_search",
		label: "Experience search",
		description:
			"Search past boards, traces, findings and notes by keyword/TF-IDF. Use before retrying a known technique or when a challenge looks like a previous one.",
		parameters: Type.Object({
			query: Type.String(),
			kind: Type.Optional(
				Type.Union([
					Type.Literal("board"),
					Type.Literal("trace"),
					Type.Literal("finding"),
					Type.Literal("note"),
					Type.Literal("plan"),
				]),
			),
			box: Type.Optional(Type.String()),
			family: Type.Optional(Type.String()),
			limit: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["--query", params.query];
				if (params.kind) args.push("--kind", params.kind);
				if (params.box) args.push("--box", params.box);
				if (params.family) args.push("--family", params.family);
				if (params.limit) args.push("--limit", String(params.limit));
				return result(runRecall(args));
			} catch (error) {
				return result(`experience_search failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "experience_stats",
		label: "Experience index stats",
		description: "Show how many boards/traces/findings/notes are available to experience_search.",
		parameters: Type.Object({}),
		async execute() {
			try {
				return result(runRecall(["--query", "stats", "--stats"]));
			} catch (error) {
				return result(`experience_stats failed: ${errorText(error)}`, true);
			}
		},
	});
}
