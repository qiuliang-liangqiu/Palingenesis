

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
 * relay: plan/verify a reverse relay from a controlled host.
 *
 * Wraps ~/.pi/agent/bin/relay.py. It prints the command to run inside the
 * controlled container and can verify the resulting public port from here.
 * It never executes the remote command itself.
 */
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
const PI_ROOT = process.env.PI_CODING_AGENT_DIR?.trim() || join(homedir(), ".pi", "agent");

const PYTHON = pickPython(process.env.PI_RELAY_PYTHON);
const SCRIPT = process.env.PI_RELAY_SCRIPT?.trim() || join(PI_ROOT, "bin", "relay.py");

function errorText(error: unknown): string {
	const anyError = error as { stderr?: Buffer | string; stdout?: Buffer | string; message?: string };
	return (anyError?.stderr ? String(anyError.stderr).trim() : "") || (anyError?.stdout ? String(anyError.stdout).trim() : "") || anyError?.message || String(error);
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

function run(args: string[]): string {
	if (!existsSync(SCRIPT)) throw new Error(`relay.py not found: ${SCRIPT}`);
	return execFileSync(PYTHON, [SCRIPT, ...args], { encoding: "utf8", timeout: 20_000, windowsHide: true, env: process.env }).trim();
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "relay_plan",
		label: "Relay plan",
		description:
			"Generate a socat/ncat/fifo reverse-relay command for an internal service (172.x) and the verify command. Run the command in the controlled container, then verify the public port.",
		parameters: Type.Object({
			listen: Type.Optional(Type.Number()),
			target: Type.Optional(Type.String({ description: "internal host:port" })),
			container: Type.Optional(Type.String({ description: "public container_addr host" })),
			method: Type.Optional(Type.Union([Type.Literal("socat"), Type.Literal("ncat"), Type.Literal("fifo")])),
		}),
		async execute(_id, params) {
			try {
				const args: string[] = [];
				if (params.listen) args.push("--listen", String(params.listen));
				if (params.target) args.push("--target", params.target);
				if (params.container) args.push("--container", params.container);
				if (params.method) args.push("--method", params.method);
				return result(run(args));
			} catch (error) {
				return result(`relay_plan failed: ${errorText(error)}`, true);
			}
		},
	});

	pi.registerTool({
		name: "relay_verify",
		label: "Relay verify",
		description: "Verify a relayed port from the worker side and print the banner (e.g. SSH-2.0).",
		parameters: Type.Object({
			hostport: Type.String({ description: "host:port" }),
			timeout: Type.Optional(Type.Number()),
		}),
		async execute(_id, params) {
			try {
				const args = ["--verify", params.hostport];
				if (params.timeout) args.push("--timeout", String(params.timeout));
				return result(run(args));
			} catch (error) {
				return result(`relay_verify failed: ${errorText(error)}`, true);
			}
		},
	});
}
