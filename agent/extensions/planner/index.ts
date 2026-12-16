/**
 * planner: lightweight D-CIPHER-style planner.
 *
 * The planner does not execute tools. It turns a goal + current board/context
 * into 3-7 steps, each with an observable verification condition. The plan is
 * written to <cwd>/.pi-plan/current.md so the executor can read it later.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { join, resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";

const PLANNER_SYSTEM_PROMPT = `You are the planner for a CTF / security Agent. You do not execute tools and you do not solve the challenge yourself.

Your job: turn the goal and context into a short, executable plan.

Rules:
- 3 to 7 steps. Never more than 7.
- Each step must be concrete and have an observable verification condition.
- Do not write "recon more", "try harder", "read the source" as a step. Say what to inspect and what result would change the next action.
- Prefer steps that distinguish hypotheses, not steps that repeat the same assumption.
- Include a stop/abandon condition when the plan has low information gain.
- Do not invent flags, credentials, or facts that are not in the context.
- If the context is insufficient, make the first step an information-gathering step with a clear oracle.

Output JSON only, no markdown fence:
{
  "goal": "...",
  "assumptions": ["..."],
  "steps": [
    {"n": 1, "title": "...", "action": "...", "verify": "...", "risk": "..."}
  ],
  "stop_conditions": ["..."]
}`;

function planDir(ctx: ExtensionContext): string {
	const env = process.env.PI_PLAN_DIR?.trim();
	return env ? resolve(env) : join(ctx.cwd, ".pi-plan");
}

function modelFor(ctx: ExtensionContext) {
	const spec = process.env.PI_PLANNER_MODEL?.trim();
	if (spec) {
		const slash = spec.indexOf("/");
		if (slash > 0) {
			const found = ctx.modelRegistry.find(spec.slice(0, slash), spec.slice(slash + 1));
			if (found) return found;
		}
	}
	return ctx.model ?? null;
}

function parsePlan(text: string): Record<string, unknown> | undefined {
	const trimmed = text.trim();
	const start = trimmed.indexOf("{");
	const end = trimmed.lastIndexOf("}");
	if (start < 0 || end <= start) return undefined;
	try {
		const data = JSON.parse(trimmed.slice(start, end + 1)) as Record<string, unknown>;
		return data && typeof data === "object" ? data : undefined;
	} catch {
		return undefined;
	}
}

function renderPlan(plan: Record<string, unknown>): string {
	const lines = [`# Plan: ${String(plan.goal ?? "")}`, ""];
	const assumptions = Array.isArray(plan.assumptions) ? plan.assumptions : [];
	if (assumptions.length > 0) {
		lines.push("## Assumptions");
		for (const item of assumptions) lines.push(`- ${String(item)}`);
		lines.push("");
	}
	lines.push("## Steps");
	const steps = Array.isArray(plan.steps) ? plan.steps : [];
	for (const raw of steps.slice(0, 7)) {
		const step = (raw ?? {}) as Record<string, unknown>;
		lines.push(`${String(step.n ?? "?")}. **${String(step.title ?? "")}**`);
		lines.push(`   - action: ${String(step.action ?? "")}`);
		lines.push(`   - verify: ${String(step.verify ?? "")}`);
		if (step.risk) lines.push(`   - risk: ${String(step.risk)}`);
	}
	const stops = Array.isArray(plan.stop_conditions) ? plan.stop_conditions : [];
	if (stops.length > 0) {
		lines.push("", "## Stop conditions");
		for (const item of stops) lines.push(`- ${String(item)}`);
	}
	return lines.join("\n");
}

function result(text: string, isError = false) {
	return { content: [{ type: "text" as const, text: text.trim() || "(empty)" }], details: {}, isError };
}

export default function (pi: ExtensionAPI) {
	pi.registerTool({
		name: "plan_task",
		label: "Plan task",
		description:
			"Create a 3-7 step plan for a multi-step challenge. The planner does not execute tools; it writes .pi-plan/current.md and returns the plan.",
		parameters: Type.Object({
			goal: Type.String(),
			context: Type.Optional(Type.String()),
			max_steps: Type.Optional(Type.Number()),
		}),
		async execute(_id, params, _signal, _onUpdate, ctx) {
			const model = modelFor(ctx);
			if (!model) return result("plan_task failed: no model available", true);
			try {
				const maxSteps = Math.max(3, Math.min(7, Math.floor(params.max_steps ?? 5)));
				const prompt = [
					`Goal: ${params.goal}`,
					`Max steps: ${maxSteps}`,
					"",
					"Context (board / notes / observations):",
					params.context?.trim() || "(none)",
					"",
					"Produce the plan JSON now.",
				].join("\n");
				const response = await ctx.modelRegistry.complete(
					model,
					{
						systemPrompt: PLANNER_SYSTEM_PROMPT,
						messages: [
							{
								role: "user",
								content: [{ type: "text", text: prompt }],
								timestamp: Date.now(),
							},
						],
					},
					{
						maxTokens: 1600,
						signal: ctx.signal,
						cacheRetention: "none",
						sessionId: randomUUID(),
					},
				);
				if (response.stopReason === "aborted") return result("plan_task aborted", true);
				const text = response.content
					.filter((item): item is { type: "text"; text: string } => item.type === "text")
					.map((item) => item.text)
					.join("\n");
				const plan = parsePlan(text);
				if (!plan) return result(`plan_task: planner did not return valid JSON:\n${text.slice(0, 1200)}`, true);
				if (Array.isArray(plan.steps)) plan.steps = plan.steps.slice(0, maxSteps);
				const dir = planDir(ctx);
				mkdirSync(dir, { recursive: true });
				const md = renderPlan(plan);
				writeFileSync(join(dir, "current.md"), `${md}\n`, "utf8");
				writeFileSync(join(dir, "current.json"), `${JSON.stringify(plan, null, 2)}\n`, "utf8");
				return result(`${md}\n\nPlan file: ${join(dir, "current.md")}`);
			} catch (error) {
				const message = error instanceof Error ? error.message : String(error);
				return result(`plan_task failed: ${message}`, true);
			}
		},
	});

	pi.registerTool({
		name: "plan_show",
		label: "Show plan",
		description: "Show the current .pi-plan/current.md plan.",
		parameters: Type.Object({}),
		async execute(_id, _params, _signal, _onUpdate, ctx) {
			try {
				const file = join(planDir(ctx), "current.md");
				return result(readFileSync(file, "utf8"));
			} catch {
				return result("No plan yet. Use plan_task first.", true);
			}
		},
	});
}
