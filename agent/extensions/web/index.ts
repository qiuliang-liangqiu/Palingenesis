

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
 * web: small web execution layer for Pi.
 *
 * Wraps ~/.pi/agent/bin/web.py:
 *   web_request  - raw HTTP with headers/cookies/proxy/session
 *   web_extract  - links/forms/scripts/comments from HTML
 *   web_browser  - Playwright if available, otherwise Edge headless
 *
 * This is not a scanner and never submits flags. Use it for authorized
 * challenge targets only.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_WEB_PYTHON);
const SCRIPT = process.env.PI_WEB_SCRIPT?.trim() || join(PI_ROOT, "bin", "web.py");
const MATRIX_SCRIPT = process.env.PI_WEB_MATRIX_SCRIPT?.trim() || join(PI_ROOT, "bin", "web_matrix.py");

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (
		(anyError?.stderr ? String(anyError.stderr).trim() : "") ||
		(anyError?.stdout ? String(anyError.stdout).trim() : "") ||
		anyError?.message ||
		String(error)
	);
}

function runWeb(args: string[]): string {
	if (!existsSync(SCRIPT)) throw new Error(`web.py not found: ${SCRIPT}`);
	return execFileSync(PYTHON, [SCRIPT, "--json", ...args], {
		encoding: "utf8",
		timeout: 60_000,
		windowsHide: true,
		env: process.env,
	}).trim();
}

function runMatrix(args: string[]): string {
	if (!existsSync(MATRIX_SCRIPT)) throw new Error(`web_matrix.py not found: ${MATRIX_SCRIPT}`);
	return execFileSync(PYTHON, [MATRIX_SCRIPT, ...args], {
		encoding: "utf8",
		timeout: 120_000,
		windowsHide: true,
		env: process.env,
	}).trim();
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

function repeated(flag: string, values: string[] | undefined): string[] {
	return values && values.length > 0 ? [flag, ...values] : [];
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "web_request",
		label: "Web request",
		description:
			"Send one HTTP request and return status/headers/body hash/preview. Supports headers, cookies, proxy, cookie-jar session file. Never submits flags.",
		parameters: Type.Object({
			url: Type.String(),
			method: Type.Optional(Type.String()),
			headers: Type.Optional(Type.Array(Type.String({ description: "Name: value" }))),
			cookies: Type.Optional(Type.Array(Type.String({ description: "name=value; name2=value2" }))),
			data: Type.Optional(Type.String()),
			json_body: Type.Optional(Type.String()),
			proxy: Type.Optional(Type.String()),
			timeout: Type.Optional(Type.Number()),
			follow: Type.Optional(Type.Boolean()),
			insecure: Type.Optional(Type.Boolean()),
			save_body: Type.Optional(Type.String()),
			session: Type.Optional(Type.String({ description: "cookie jar JSON path" })),
			max_body: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["request", "--url", params.url];
				if (params.method) args.push("--method", params.method);
				args.push(...repeated("--header", params.headers));
				args.push(...repeated("--cookie", params.cookies));
				if (params.data !== undefined) args.push("--data", params.data);
				if (params.json_body !== undefined) args.push("--json-body", params.json_body);
				if (params.proxy) args.push("--proxy", params.proxy);
				if (params.timeout) args.push("--timeout", String(params.timeout));
				if (params.follow === false) args.push("--no-follow");
				if (params.insecure) args.push("--insecure");
				if (params.save_body) args.push("--save-body", params.save_body);
				if (params.session) args.push("--session", params.session);
				if (params.max_body) args.push("--max-body", String(params.max_body));
				return result(runWeb(args));
			} catch (error) {
				return result(`web_request failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "web_extract",
		label: "Web extract",
		description:
			"Fetch a URL (or parse a saved HTML file) and extract links, forms, scripts, comments and meta tags.",
		parameters: Type.Object({
			url: Type.Optional(Type.String()),
			file: Type.Optional(Type.String()),
			headers: Type.Optional(Type.Array(Type.String())),
			cookies: Type.Optional(Type.Array(Type.String())),
			proxy: Type.Optional(Type.String()),
			session: Type.Optional(Type.String()),
		}),
		async execute(_id, params) {
			try {
				const args = ["extract"];
				if (params.url) args.push("--url", params.url);
				if (params.file) args.push("--file", params.file);
				args.push(...repeated("--header", params.headers));
				args.push(...repeated("--cookie", params.cookies));
				if (params.proxy) args.push("--proxy", params.proxy);
				if (params.session) args.push("--session", params.session);
				return result(runWeb(args));
			} catch (error) {
				return result(`web_extract failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "web_matrix",
		label: "Web method matrix",
		description:
			"Probe one endpoint with GET/POST form/JSON/multipart and login payload variants before declaring it broken. Reports status/len/location/cookie differences and flag routes.",
		parameters: Type.Object({
			url: Type.String(),
			methods: Type.Optional(Type.String()),
			content_types: Type.Optional(Type.String()),
			payloads: Type.Optional(Type.Array(Type.String())),
			payload_file: Type.Optional(Type.String()),
			no_default_payloads: Type.Optional(Type.Boolean()),
			user_field: Type.Optional(Type.String()),
			pass_field: Type.Optional(Type.String()),
			headers: Type.Optional(Type.Array(Type.String())),
			cookies: Type.Optional(Type.Array(Type.String())),
			proxy: Type.Optional(Type.String()),
			timeout: Type.Optional(Type.Number()),
			follow: Type.Optional(Type.Boolean()),
			insecure: Type.Optional(Type.Boolean()),
			max_requests: Type.Optional(Type.Number()),
			flag_paths: Type.Optional(Type.String()),
		}),
		async execute(_id, params) {
			try {
				const args = [params.url];
				if (params.methods) args.push("--methods", params.methods);
				if (params.content_types) args.push("--content-types", params.content_types);
				for (const payload of params.payloads ?? []) args.push("--payload", payload);
				if (params.payload_file) args.push("--payload-file", params.payload_file);
				if (params.no_default_payloads) args.push("--no-default-payloads");
				if (params.user_field) args.push("--user-field", params.user_field);
				if (params.pass_field) args.push("--pass-field", params.pass_field);
				for (const header of params.headers ?? []) args.push("--headers", header);
				for (const cookie of params.cookies ?? []) args.push("--cookies", cookie);
				if (params.proxy) args.push("--proxy", params.proxy);
				if (params.timeout) args.push("--timeout", String(params.timeout));
				if (params.follow) args.push("--follow");
				if (params.insecure) args.push("--insecure");
				if (params.max_requests) args.push("--max-requests", String(params.max_requests));
				if (params.flag_paths) args.push("--flag-paths", params.flag_paths);
				return result(runMatrix(args));
			} catch (error) {
				return result(`web_matrix failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "web_browser",
		label: "Web browser",
		description:
			"Open a page in a headless browser (Playwright if installed, otherwise Edge --dump-dom). Supports open/click/fill/text/screenshot. Use for JS-rendered pages and auth flows.",
		parameters: Type.Object({
			url: Type.String(),
			action: Type.Optional(
				Type.Union([
					Type.Literal("open"),
					Type.Literal("click"),
					Type.Literal("fill"),
					Type.Literal("text"),
					Type.Literal("screenshot"),
				]),
			),
			selector: Type.Optional(Type.String()),
			value: Type.Optional(Type.String()),
			screenshot: Type.Optional(Type.String()),
			proxy: Type.Optional(Type.String()),
			timeout: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["browser", "--url", params.url];
				if (params.action) args.push("--action", params.action);
				if (params.selector) args.push("--selector", params.selector);
				if (params.value !== undefined) args.push("--value", params.value);
				if (params.screenshot) args.push("--screenshot", params.screenshot);
				if (params.proxy) args.push("--proxy", params.proxy);
				if (params.timeout) args.push("--timeout", String(params.timeout));
				return result(runWeb(args));
			} catch (error) {
				return result(`web_browser failed: ${errorText(error)}`, true);
			}
		},
	});
}
