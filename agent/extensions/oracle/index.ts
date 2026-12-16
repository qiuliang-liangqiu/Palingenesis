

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
 * oracle: generic black-box scoring-oracle combo search.
 *
 * Wraps ~/.pi/agent/bin/oracle_combo.py:
 *   singles/pairs/triples; configurable body mode/fields/headers/proxy;
 *   stop on flag or pass status/score.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_ORACLE_PYTHON);
const SCRIPT = process.env.PI_ORACLE_SCRIPT?.trim() || join(PI_ROOT, "bin", "oracle_combo.py");

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (anyError?.stderr ? String(anyError.stderr).trim() : "") || (anyError?.stdout ? String(anyError.stdout).trim() : "") || anyError?.message || String(error);
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "oracle_combo",
		label: "Oracle combo",
		description:
			"Test a black-box scoring oracle: singles, pairs, optionally triples. Use when score/rules look inconsistent; stop on flag or pass status/score. Sequential and rate-limited.",
		parameters: Type.Object({
			url: Type.String(),
			template: Type.Optional(Type.String({ description: "body template containing {{EXPR}}" })),
			template_file: Type.Optional(Type.String()),
			tokens: Type.Array(Type.String()),
			method: Type.Optional(Type.String()),
			body_mode: Type.Optional(Type.Union([Type.Literal("json"), Type.Literal("form"), Type.Literal("raw"), Type.Literal("multipart")])),
			body_field: Type.Optional(Type.String()),
			extra: Type.Optional(Type.Array(Type.String({ description: "key=value" }))),
			headers: Type.Optional(Type.Array(Type.String())),
			cookies: Type.Optional(Type.Array(Type.String())),
			proxy: Type.Optional(Type.String()),
			timeout: Type.Optional(Type.Number()),
			insecure: Type.Optional(Type.Boolean()),
			combos: Type.Optional(Type.String({ description: "e.g. 1,2,3" })),
			no_pairs: Type.Optional(Type.Boolean()),
			max_probes: Type.Optional(Type.Number()),
			sleep: Type.Optional(Type.Number()),
			score_field: Type.Optional(Type.String()),
			status_field: Type.Optional(Type.String()),
			rules_field: Type.Optional(Type.String()),
			flag_field: Type.Optional(Type.String()),
			pass_status: Type.Optional(Type.String()),
			pass_score: Type.Optional(Type.Number()),
			top: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			if (!existsSync(SCRIPT)) return result(`oracle_combo.py not found: ${SCRIPT}`, true);
			if (!params.template && !params.template_file) return result("oracle_combo failed: template or template_file is required", true);
			const temp = mkdtempSync(join(tmpdir(), "pi-oracle-"));
			try {
				const templateFile = params.template_file || join(temp, "template.txt");
				if (!params.template_file) writeFileSync(templateFile, params.template || "", "utf8");
				const tokensFile = join(temp, "tokens.txt");
				writeFileSync(tokensFile, params.tokens.join("\n") + "\n", "utf8");
				const args = ["--url", params.url, "--template", templateFile, "--tokens", tokensFile];
				if (params.method) args.push("--method", params.method);
				if (params.body_mode) args.push("--body-mode", params.body_mode);
				if (params.body_field) args.push("--body-field", params.body_field);
				for (const item of params.extra ?? []) args.push("--extra", item);
				for (const item of params.headers ?? []) args.push("--headers", item);
				for (const item of params.cookies ?? []) args.push("--cookies", item);
				if (params.proxy) args.push("--proxy", params.proxy);
				if (params.timeout) args.push("--timeout", String(params.timeout));
				if (params.insecure) args.push("--insecure");
				if (params.combos) args.push("--combos", params.combos);
				if (params.no_pairs) args.push("--no-pairs");
				if (params.max_probes) args.push("--max-probes", String(params.max_probes));
				if (params.sleep !== undefined) args.push("--sleep", String(params.sleep));
				if (params.score_field) args.push("--score-field", params.score_field);
				if (params.status_field) args.push("--status-field", params.status_field);
				if (params.rules_field) args.push("--rules-field", params.rules_field);
				if (params.flag_field) args.push("--flag-field", params.flag_field);
				if (params.pass_status) args.push("--pass-status", params.pass_status);
				if (params.pass_score !== undefined) args.push("--pass-score", String(params.pass_score));
				if (params.top) args.push("--top", String(params.top));
				const text = execFileSync(PYTHON, [SCRIPT, ...args], {
					encoding: "utf8",
					timeout: 240_000,
					windowsHide: true,
					env: process.env,
				}).trim();
				return result(text.length > 6000 ? `${text.slice(0, 5800)}\n…` : text);
			} catch (error) {
				return result(`oracle_combo failed: ${errorText(error)}`, true);
			} finally {
				rmSync(temp, { recursive: true, force: true });
			}
		},
	});
}
