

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
 * findings: evidence-gated findings DB + handoff.
 *
 * Distilled from pentest-ai-agents (findings.sh / handoff.sh) and Shannon's
 * "no exploit, no report" rule. Backed by ~/.pi/agent/bin/findings.py.
 *
 * A finding can be:
 *   candidate       - plausible, not yet proven
 *   verified        - requires --evidence
 *   false-positive  - requires a reason
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_FINDINGS_PYTHON);
const SCRIPT =
	process.env.PI_FINDINGS_SCRIPT?.trim() || join(PI_ROOT, "bin", "findings.py");
const STATUSES = ["candidate", "verified", "false-positive"] as const;
const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

const TBENCH_WORK = (process.env.TBENCH_WORK_DIR || process.env.PI_WORK_DIR || "").trim();
// Match the board extension: standalone installs fall back to the agent root
// so box_select isolates findings under <agent>/teams/<code>/findings.db.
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

function dbPath(ctx: ExtensionContext): string {
	const env = process.env.PI_FINDINGS_DB?.trim();
	if (env) return resolve(env);
	const boxDir = (process.env.TEAM_BOX_DIR || process.env.PI_BOX_DIR || "").trim();
	if (boxDir) return join(resolve(boxDir), "findings.db");
	const code = currentBox();
	if (code) return join(BOX_BASE, "teams", code, "findings.db");
	const cwd = resolve(ctx.cwd);
	const teamsRoot = resolve(join(PI_ROOT, "teams"));
	if (cwd === teamsRoot || cwd.startsWith(`${teamsRoot}\\`) || cwd.startsWith(`${teamsRoot}/`)) {
		return join(cwd, "findings.db");
	}
	return join(cwd, ".pi-findings", "findings.db");
}

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (
		(anyError?.stderr ? String(anyError.stderr).trim() : "") ||
		(anyError?.stdout ? String(anyError.stdout).trim() : "") ||
		anyError?.message ||
		String(error)
	);
}

function runFindings(ctx: ExtensionContext, args: string[]): string {
	if (!existsSync(SCRIPT)) throw new Error(`findings.py not found: ${SCRIPT}`);
	return execFileSync(PYTHON, [SCRIPT, "--db", dbPath(ctx), ...args], {
		encoding: "utf8",
		timeout: 15_000,
		windowsHide: true,
		env: process.env,
	}).trim();
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

function statusParam() {
	return Type.Union(STATUSES.map((status) => Type.Literal(status)));
}

function severityParam() {
	return Type.Union(SEVERITIES.map((severity) => Type.Literal(severity)));
}

function repeated(flag: string, values: string[] | undefined): string[] {
	if (!values || values.length === 0) return [];
	return [flag, ...values];
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "finding_init",
		label: "Init findings",
		description: "Set engagement name/scope for the local findings DB.",
		parameters: Type.Object({
			name: Type.Optional(Type.String()),
			scope: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["init"];
				if (params.name) args.push("--name", params.name);
				if (params.scope) args.push("--scope", params.scope);
				return result(runFindings(ctx, args));
			} catch (error) {
				return result(`finding_init failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_add",
		label: "Add finding",
		description:
			"Add a finding. Default status is candidate; verified requires evidence. This is evidence, not a hypothesis (use ideas for hypotheses).",
		parameters: Type.Object({
			title: Type.String(),
			status: Type.Optional(statusParam()),
			severity: Type.Optional(severityParam()),
			evidence: Type.Optional(Type.Array(Type.String())),
			request: Type.Optional(Type.String()),
			response: Type.Optional(Type.String()),
			notes: Type.Optional(Type.String()),
			family: Type.Optional(Type.String()),
			playbook: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["add", "--title", params.title];
				if (params.status) args.push("--status", params.status);
				if (params.severity) args.push("--severity", params.severity);
				args.push(...repeated("--evidence", params.evidence));
				if (params.request) args.push("--request", params.request);
				if (params.response) args.push("--response", params.response);
				if (params.notes) args.push("--notes", params.notes);
				if (params.family) args.push("--family", params.family);
				if (params.playbook) args.push("--playbook", params.playbook);
				return result(runFindings(ctx, args));
			} catch (error) {
				return result(`finding_add failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_list",
		label: "List findings",
		description: "List findings, optionally filtered by status.",
		parameters: Type.Object({
			status: Type.Optional(statusParam()),
			family: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["list"];
				if (params.status) args.push("--status", params.status);
				if (params.family) args.push("--family", params.family);
				return result(runFindings(ctx, args));
			} catch (error) {
				return result(`finding_list failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_show",
		label: "Show finding",
		description: "Show one finding with evidence, request/response and notes.",
		parameters: Type.Object({ finding_id: Type.String() }),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				return result(runFindings(ctx, ["show", params.finding_id]));
			} catch (error) {
				return result(`finding_show failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_verify",
		label: "Verify finding",
		description:
			"Promote a finding to verified. Requires at least one evidence string (request/response, PoC output, file path).",
		parameters: Type.Object({
			finding_id: Type.String(),
			evidence: Type.Array(Type.String()),
			request: Type.Optional(Type.String()),
			response: Type.Optional(Type.String()),
			notes: Type.Optional(Type.String()),
			family: Type.Optional(Type.String()),
			playbook: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["verify", params.finding_id, ...repeated("--evidence", params.evidence)];
				if (params.request) args.push("--request", params.request);
				if (params.response) args.push("--response", params.response);
				if (params.notes) args.push("--notes", params.notes);
				if (params.family) args.push("--family", params.family);
				if (params.playbook) args.push("--playbook", params.playbook);
				return result(runFindings(ctx, args));
			} catch (error) {
				return result(`finding_verify failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_update",
		label: "Update finding",
		description: "Update title/severity/evidence/family/playbook/notes for one finding. Verified still requires evidence.",
		parameters: Type.Object({
			finding_id: Type.String(),
			title: Type.Optional(Type.String()),
			status: Type.Optional(statusParam()),
			severity: Type.Optional(severityParam()),
			evidence: Type.Optional(Type.Array(Type.String())),
			request: Type.Optional(Type.String()),
			response: Type.Optional(Type.String()),
			notes: Type.Optional(Type.String()),
			family: Type.Optional(Type.String()),
			playbook: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["update", params.finding_id];
				if (params.title !== undefined) args.push("--title", params.title);
				if (params.status) args.push("--status", params.status);
				if (params.severity) args.push("--severity", params.severity);
				if (params.evidence) args.push(...repeated("--evidence", params.evidence));
				if (params.request !== undefined) args.push("--request", params.request);
				if (params.response !== undefined) args.push("--response", params.response);
				if (params.notes !== undefined) args.push("--notes", params.notes);
				if (params.family !== undefined) args.push("--family", params.family);
				if (params.playbook !== undefined) args.push("--playbook", params.playbook);
				return result(runFindings(ctx, args));
			} catch (error) {
				return result(`finding_update failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_false_positive",
		label: "Mark false positive",
		description: "Close a finding as false-positive. Requires a reason in notes.",
		parameters: Type.Object({
			finding_id: Type.String(),
			notes: Type.String(),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				return result(runFindings(ctx, ["false-positive", params.finding_id, "--notes", params.notes]));
			} catch (error) {
				return result(`finding_false_positive failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "finding_handoff",
		label: "Write handoff",
		description: "Write a handoff.md with verified findings, open candidates and next actions.",
		parameters: Type.Object({
			out: Type.Optional(Type.String()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			try {
				const args = ["handoff"];
				if (params.out) args.push("--out", params.out);
				const text = runFindings(ctx, args);
				return result(text.length > 4000 ? `${text.slice(0, 3800)}\n…` : text);
			} catch (error) {
				return result(`finding_handoff failed: ${errorText(error)}`, true);
			}
		},
	});
}
