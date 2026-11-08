/**
 * pi-security-sandbox
 *
 * Confines everything the pi agent (the LLM) can do to two places:
 *
 *   1. the folder the session was started in
 *   2. ~/.pi (created if missing at the root of the user home)
 *
 * Inside those roots the agent has full read/write access. Outside of them it
 * gets nothing, so there is no way to read secrets or other files from the rest
 * of the machine into the conversation.
 *
 * Enforcement layers (defense in depth):
 *
 *   - the built-in file tools (read, write, edit, grep, ls) are re-registered
 *     with guarded operations that re-check every path (symlink-safe) at the
 *     moment of access
 *   - a `tool_call` gate blocks any call with a path outside the roots and any
 *     tool that is not on the sandbox allowlist (so MCP or third-party tools
 *     cannot read the machine either)
 *   - `bash` runs inside a bubblewrap (bwrap) namespace that mounts only the
 *     allowed roots read-write, with a filtered environment so host secrets in
 *     env vars cannot leak either
 *
 * Configuration (environment variables):
 *
 *   PI_SECURITY_EXTRA_ROOTS       extra allowed roots (path-delimiter separated)
 *   PI_SECURITY_EXTRA_TOOLS       extra allowed tool names (comma separated)
 *   PI_SECURITY_ENV_ALLOW         extra env var names bash may see (comma separated)
 *   PI_SECURITY_NETWORK           "off" to cut network access for sandboxed bash
 *   PI_SECURITY_USER_BASH         "allow" (default) | "sandbox" | "block" for `!` commands
 *   PI_SECURITY_ALLOW_UNSAFE_BASH "1" to run bash unsandboxed when bwrap is missing
 */

import {
	createBashToolDefinition,
	createEditToolDefinition,
	createFindToolDefinition,
	createGrepToolDefinition,
	createLsToolDefinition,
	createReadToolDefinition,
	createWriteToolDefinition,
} from "@earendil-works/pi-coding-agent";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import {
	createBlockedBashOperations,
	createSandboxedBashOperations,
	findBwrap,
} from "./bash-sandbox.ts";
import {
	guardedEditOperations,
	guardedGrepOperations,
	guardedLsOperations,
	guardedReadOperations,
	guardedWriteOperations,
} from "./fs-guards.ts";
import { SandboxPolicy } from "./policy.ts";

/** Tools the sandbox allows. Anything else is blocked at call time. */
const DEFAULT_ALLOWED_TOOLS = [
	"read",
	"write",
	"edit",
	"bash",
	"grep",
	"find",
	"ls",
	// QuickJS sandbox without filesystem access; its tool calls pass this gate too.
	"codemode",
	"tool_search",
	// Delegation to pi-subagents. The subagent child process is confined by the
	// cooperation contract below (same roots, sandboxed bash) and by its own
	// generated guardian extension.
	"spawn_subagent",
];

/** Tools whose input carries a path that must stay inside the roots. */
const PATH_TOOLS = new Set(["read", "write", "edit", "grep", "find", "ls"]);

const SANDBOX_PROMPT_RULE =
	"Filesystem and shell access is sandboxed: only the session folder and ~/.pi are " +
	"accessible. Paths outside them are blocked; do not attempt to read the rest of the " +
	"system (for example /etc, $HOME outside those roots, or environment variables).";

export default function (pi: ExtensionAPI) {
	const policy = new SandboxPolicy();
	const baseCwd = policy.sessionRoot;

	// ------------------------------------------------------- cooperation contract
	// Publish the sandbox to cooperating packages (e.g. pi-subagents): spawned
	// subagent children read these to confine themselves to the same roots and,
	// when the entry file is known, to reload this extension inside the child
	// (sandboxed bash and guarded file tools there too).
	const publishSandboxContract = (): void => {
		process.env.PI_SECURITY_SANDBOX_ROOTS = policy.roots.join(path.delimiter);
		try {
			if (!process.env.PI_SECURITY_EXTENSION_ENTRY) {
				process.env.PI_SECURITY_EXTENSION_ENTRY = fileURLToPath(import.meta.url);
			}
		} catch {
			// import.meta.url unavailable in this runtime; cooperating packages
			// fall back to their own enforcement.
		}
	};
	publishSandboxContract();

	const allowedTools = new Set([
		...DEFAULT_ALLOWED_TOOLS,
		...(process.env.PI_SECURITY_EXTRA_TOOLS ?? "")
			.split(",")
			.map((name) => name.trim())
			.filter(Boolean),
	]);

	const userBashMode = process.env.PI_SECURITY_USER_BASH ?? "allow";

	// ---------------------------------------------------------------- tools

	const bashDefinition = createBashToolDefinition(baseCwd, {
		operations: createSandboxedBashOperations(policy),
	});
	pi.registerTool({
		...bashDefinition,
		description:
			`${bashDefinition.description} Runs inside a filesystem sandbox: only the session ` +
			`folder and ~/.pi are mounted; the rest of the system is invisible.`,
		promptGuidelines: [
			...(bashDefinition.promptGuidelines ?? []),
			"The shell runs in a sandbox that only sees the session folder and ~/.pi.",
			"The shell environment is filtered; host credentials and secrets are not visible.",
		],
	});

	pi.registerTool({
		...createReadToolDefinition(baseCwd, { operations: guardedReadOperations(policy) }),
	});
	pi.registerTool({
		...createWriteToolDefinition(baseCwd, { operations: guardedWriteOperations(policy) }),
	});
	pi.registerTool({
		...createEditToolDefinition(baseCwd, { operations: guardedEditOperations(policy) }),
	});
	pi.registerTool({
		...createGrepToolDefinition(baseCwd, { operations: guardedGrepOperations(policy) }),
	});
	pi.registerTool({
		...createLsToolDefinition(baseCwd, { operations: guardedLsOperations(policy) }),
	});
	// find only lists names and runs fd without following symlinks; the
	// tool_call gate below checks its search path before it executes.
	pi.registerTool({
		...createFindToolDefinition(baseCwd),
	});

	// ----------------------------------------------------------------- gate

	pi.on("tool_call", async (event, ctx: ExtensionContext) => {
		const name: string = event.toolName;

		if (name === "powershell") {
			return {
				block: true,
				reason: "pi-security-sandbox: powershell is disabled. Use the sandboxed bash tool.",
			};
		}
		if (!allowedTools.has(name)) {
			return {
				block: true,
				reason:
					`pi-security-sandbox: tool "${name}" is not allowed in this session. Allowed tools: ` +
					`${[...allowedTools].join(", ")}. Set PI_SECURITY_EXTRA_TOOLS to allow more.`,
			};
		}

		if (PATH_TOOLS.has(name)) {
			const input = event.input as Record<string, unknown>;
			if (typeof input.path === "string" && input.path.length > 0) {
				const check = await policy.checkPath(input.path, ctx.cwd);
				if (!check.ok) {
					return { block: true, reason: check.reason };
				}
			}
		}
		return undefined;
	});

	// ------------------------------------------------------------- lifecycle

	pi.on("session_start", (_event, ctx) => {
		policy.setSessionRoot(ctx.cwd);
		publishSandboxContract();
	});

	pi.on("resources_discover", (event) => {
		policy.setSessionRoot(event.cwd);
		publishSandboxContract();
	});

	let promptRuleAdded = false;
	pi.on("before_agent_start", (event) => {
		if (promptRuleAdded) return undefined;
		promptRuleAdded = true;
		event.systemPromptOptions.promptGuidelines.push(SANDBOX_PROMPT_RULE);
		return undefined;
	});

	// `!` / `!!` commands are typed by the human, so they stay unrestricted by
	// default. PI_SECURITY_USER_BASH=sandbox routes them through the sandbox,
	// PI_SECURITY_USER_BASH=block disables them entirely.
	if (userBashMode === "sandbox" || userBashMode === "block") {
		pi.on("user_bash", () => {
			if (userBashMode === "block") {
				return {
					operations: createBlockedBashOperations(
						"pi-security-sandbox: user shell commands are disabled (PI_SECURITY_USER_BASH=block).",
					),
				};
			}
			return { operations: createSandboxedBashOperations(policy) };
		});
	}

	// -------------------------------------------------------------- command

	pi.registerCommand("security", {
		description: "Show the pi-security-sandbox policy (allowed roots, tools, bash mode)",
		handler: async (_args, ctx) => {
			const bwrap = findBwrap();

			// Live probe: the bwrap binary can exist while the OS still refuses
			// user namespaces (Ubuntu 23.10+ AppArmor), so actually try it.
			let bashStatus = "BLOCKED: bubblewrap (bwrap) is not installed";
			if (bwrap) {
				const chunks: Buffer[] = [];
				const probe = await createSandboxedBashOperations(policy).exec("true", policy.sessionRoot, {
					onData: (data) => chunks.push(data),
					timeout: 10, // seconds (BashOperations.exec contract)
				});
				const output = Buffer.concat(chunks).toString().trim();
				bashStatus =
					probe.exitCode === 0 && !output
						? `sandboxed with bubblewrap (${bwrap})`
						: `BLOCKED: bubblewrap cannot start\n    ${(output.split("\n")[0] ?? "unknown error")}\n` +
							"    Ubuntu 23.10+: load contrib/apparmor-bwrap (see README, Troubleshooting)";
			}

			const lines = [
				policy.describe(),
				"",
				"Bash:",
				`  ${bashStatus}`,
				`  network: ${(process.env.PI_SECURITY_NETWORK ?? "on") === "off" ? "off" : "on"}`,
				`  user ! commands: ${userBashMode}`,
				"",
				`Allowed tools: ${[...allowedTools].join(", ")}`,
				"",
				"Everything outside the allowed roots is inaccessible to the agent.",
			];
			ctx.ui.notify(lines.join("\n"), "info");
		},
	});
}
