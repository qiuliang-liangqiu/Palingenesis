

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
 * poc-kb: local generic CTF/PoC full-text knowledge base.
 *
 * Indexes skills/ctf markdown files and payload-index.jsonl only; never previous
 * evaluation runs, teams/, analysis/ or sessions/.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_POC_KB_PYTHON);
const SCRIPT = process.env.PI_POC_KB_SCRIPT?.trim() || join(PI_ROOT, "bin", "poc_kb.py");
const DB = process.env.PI_POC_KB?.trim() || join(PI_ROOT, "kb", "poc-kb.sqlite");

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (anyError?.stderr ? String(anyError.stderr).trim() : "") || (anyError?.stdout ? String(anyError.stdout).trim() : "") || anyError?.message || String(error);
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

function run(args: string[]): string {
	if (!existsSync(SCRIPT)) throw new Error(`poc_kb.py not found: ${SCRIPT}`);
	return execFileSync(PYTHON, [SCRIPT, "--db", DB, ...args], {
		encoding: "utf8",
		timeout: 20_000,
		windowsHide: true,
		env: process.env,
	}).trim();
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "kb_search",
		label: "PoC KB search",
		description:
			"Search the local generic CTF/PoC full-text KB (skills/ctf + payload index). Use for public techniques/CVEs/payloads; never for historical evaluation answers.",
		parameters: Type.Object({
			query: Type.String(),
			domain: Type.Optional(Type.String({ description: "e.g. ctf-web, ctf-pwn, payload" })),
			limit: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["search", params.query];
				if (params.domain) args.push("--domain", params.domain);
				if (params.limit) args.push("--limit", String(params.limit));
				return result(run(args));
			} catch (error) {
				return result(`kb_search failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "kb_get",
		label: "PoC KB get",
		description: "Read one KB document by path (e.g. ctf-web/sql-injection.md) after kb_search.",
		parameters: Type.Object({
			path: Type.String(),
			max_chars: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["get", params.path];
				if (params.max_chars) args.push("--max-chars", String(params.max_chars));
				return result(run(args));
			} catch (error) {
				return result(`kb_get failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "kb_stats",
		label: "PoC KB stats",
		description: "Show local KB document/domain counts.",
		parameters: Type.Object({}),
		async execute() {
			try {
				return result(run(["stats"]));
			} catch (error) {
				return result(`kb_stats failed: ${errorText(error)}`, true);
			}
		},
	});
}
