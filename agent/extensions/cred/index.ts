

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
 * cred: local credential references.
 *
 * Tools never print the secret value; they resolve `cred://` internally.
 * Backed by ~/.pi/agent/bin/cred.py.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_CRED_PYTHON);
const SCRIPT = process.env.PI_CRED_SCRIPT?.trim() || join(PI_ROOT, "bin", "cred.py");
const DB = process.env.PI_CRED_DB?.trim() || "";

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (anyError?.stderr ? String(anyError.stderr).trim() : "") || (anyError?.stdout ? String(anyError.stdout).trim() : "") || anyError?.message || String(error);
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

function run(args: string[]): string {
	if (!existsSync(SCRIPT)) throw new Error(`cred.py not found: ${SCRIPT}`);
	const full = DB ? ["--db", DB, ...args] : args;
	return execFileSync(PYTHON, [SCRIPT, ...full], { encoding: "utf8", timeout: 60_000, windowsHide: true, env: process.env }).trim();
}

function repeated(flag: string, values: string[] | undefined): string[] {
	return values && values.length > 0 ? [flag, ...values] : [];
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "cred_list",
		label: "Credential refs",
		description: "List broker-managed credential references (values masked).",
		parameters: Type.Object({}),
		async execute() {
			try {
				return result(run(["list"]));
			} catch (error) {
				return result(`cred_list failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "cred_http",
		label: "Credential HTTP",
		description: "HTTP request using a cred:// reference; the secret is resolved internally and never printed.",
		parameters: Type.Object({
			ref: Type.String(),
			url: Type.String(),
			method: Type.Optional(Type.String()),
			auth: Type.Optional(Type.Union([Type.Literal("basic"), Type.Literal("bearer"), Type.Literal("header"), Type.Literal("form"), Type.Literal("json")])),
			user: Type.Optional(Type.String()),
			header: Type.Optional(Type.Array(Type.String())),
			header_name: Type.Optional(Type.String()),
			user_field: Type.Optional(Type.String()),
			pass_field: Type.Optional(Type.String()),
			field: Type.Optional(Type.Array(Type.String({ description: "key=value" }))),
			timeout: Type.Optional(Type.Number()),
			insecure: Type.Optional(Type.Boolean()),
			proxy: Type.Optional(Type.String()),
		}),
		async execute(_id, params) {
			try {
				const args = ["http", "--ref", params.ref, "--url", params.url];
				if (params.method) args.push("--method", params.method);
				if (params.auth) args.push("--auth", params.auth);
				if (params.user) args.push("--user", params.user);
				args.push(...repeated("--header", params.header));
				if (params.header_name) args.push("--header-name", params.header_name);
				if (params.user_field) args.push("--user-field", params.user_field);
				if (params.pass_field) args.push("--pass-field", params.pass_field);
				args.push(...repeated("--field", params.field));
				if (params.timeout) args.push("--timeout", String(params.timeout));
				if (params.insecure) args.push("--insecure");
				if (params.proxy) args.push("--proxy", params.proxy);
				return result(run(args));
			} catch (error) {
				return result(`cred_http failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "cred_ssh",
		label: "Credential SSH",
		description: "Run one SSH command using a cred:// reference. The password is resolved internally and never printed.",
		parameters: Type.Object({
			ref: Type.String(),
			command: Type.String(),
			host: Type.Optional(Type.String()),
			port: Type.Optional(Type.Number()),
			user: Type.Optional(Type.String()),
			timeout: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["ssh", "--ref", params.ref, "--command", params.command];
				if (params.host) args.push("--host", params.host);
				if (params.port) args.push("--port", String(params.port));
				if (params.user) args.push("--user", params.user);
				if (params.timeout) args.push("--timeout", String(params.timeout));
				return result(run(args));
			} catch (error) {
				return result(`cred_ssh failed: ${errorText(error)}`, true);
			}
		},
	});
}
