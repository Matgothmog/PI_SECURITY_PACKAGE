/**
 * pi-security-sandbox - sandboxed bash execution
 *
 * The bash tool is the classic escape hatch: any command could `cat ~/.ssh/id_rsa`.
 * So bash does not run on the host. Every command runs inside a bubblewrap
 * (bwrap) namespace that only mounts the allowed roots (session folder, ~/.pi)
 * read-write. The system stays visible read-only so normal tools work, and the
 * process environment is filtered so host secrets in env vars cannot leak into
 * the conversation either.
 */

import { spawn } from "node:child_process";
import { accessSync, constants, existsSync, lstatSync, readlinkSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createLocalBashOperations } from "@earendil-works/pi-coding-agent";
import type { BashOperations } from "@earendil-works/pi-coding-agent";
import type { SandboxPolicy } from "./policy.ts";

/** Environment variables that may cross into the sandbox. */
const ENV_ALLOW_EXACT = new Set([
	"PATH",
	"HOME",
	"USER",
	"LOGNAME",
	"SHELL",
	"TERM",
	"COLORTERM",
	"LANG",
	"TZ",
	"PWD",
	"TMPDIR",
	"EDITOR",
	"VISUAL",
	"PAGER",
]);
const ENV_ALLOW_PREFIXES = ["PI_", "LC_"];

/** Read-only parts of the host system the sandboxed shell needs to run normal tools. */
const ETC_RO_ENTRIES = [
	"passwd",
	"group",
	"nsswitch.conf",
	"hosts",
	"resolv.conf",
	"services",
	"protocols",
	"ssl",
	"ld.so.cache",
	"localtime",
];
const SYSTEM_DIRS = ["/bin", "/sbin", "/lib", "/lib32", "/lib64"];
const NIX_DIRS = [
	"/nix/store",
	"/nix/var/nix/profiles",
	"/run/current-system",
	"/etc/static",
	"/etc/profiles",
	"/etc/nix",
];

let bwrapPath: string | null | undefined;
let bashPath: string | null | undefined;

/** Locate an executable on PATH, or return null when it is unavailable. */
function findInPath(executable: string): string | null {
	for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
		if (!dir) continue;
		const candidate = path.join(dir, executable);
		try {
			accessSync(candidate, constants.X_OK);
			return candidate;
		} catch {
			// keep looking
		}
	}
	return null;
}

/** Locate the bubblewrap binary, or return null when it is unavailable. */
export function findBwrap(): string | null {
	if (bwrapPath !== undefined) return bwrapPath;
	bwrapPath = findInPath("bwrap");
	return bwrapPath;
}

/** Resolve bash across FHS systems and NixOS, falling back to /bin/sh. */
function findShell(): string {
	if (bashPath !== undefined) return bashPath ?? "/bin/sh";
	for (const candidate of [
		findInPath("bash"),
		"/run/current-system/sw/bin/bash",
		"/bin/bash",
	]) {
		if (!candidate) continue;
		try {
			accessSync(candidate, constants.X_OK);
			bashPath = candidate;
			return candidate;
		} catch {
			// keep looking
		}
	}
	bashPath = null;
	return "/bin/sh";
}

function appendReadOnlyDir(args: string[], dir: string): void {
	try {
		if (lstatSync(dir).isSymbolicLink()) {
			args.push("--symlink", readlinkSync(dir), dir);
		} else {
			args.push("--ro-bind", dir, dir);
		}
	} catch {
		// not present on this system
	}
}

/** Extra env names the user allows through PI_SECURITY_ENV_ALLOW. */
function extraAllowedEnv(): Set<string> {
	return new Set(
		(process.env.PI_SECURITY_ENV_ALLOW ?? "")
			.split(",")
			.map((name) => name.trim())
			.filter(Boolean),
	);
}

/**
 * Keep only innocuous variables. Host credentials (API keys, tokens) stay out
 * of the sandbox, so even `env` inside bash cannot leak them into the context.
 */
export function filterEnv(env: NodeJS.ProcessEnv | undefined): NodeJS.ProcessEnv {
	const source = env ?? process.env;
	const extra = extraAllowedEnv();
	const filtered: NodeJS.ProcessEnv = {};
	for (const [key, value] of Object.entries(source)) {
		if (value === undefined) continue;
		if (ENV_ALLOW_EXACT.has(key) || extra.has(key)) {
			filtered[key] = value;
			continue;
		}
		if (ENV_ALLOW_PREFIXES.some((prefix) => key.startsWith(prefix))) {
			filtered[key] = value;
		}
	}
	return filtered;
}

/** Build the bubblewrap argument list for one command. */
function bwrapArgs(policy: SandboxPolicy, cwd: string): string[] {
	// Separate pid/ipc/uts namespaces: the sandboxed shell then cannot see host
	// processes through /proc, signal them, or inspect IPC objects.
	const args = ["--die-with-parent", "--new-session", "--unshare-pid", "--unshare-ipc", "--unshare-uts"];
	if ((process.env.PI_SECURITY_NETWORK ?? "on") === "off") {
		args.push("--unshare-net");
	}

	// System files and libraries, read-only, so common tools keep working.
	if (existsSync("/usr")) {
		args.push("--ro-bind", "/usr", "/usr");
	}
	for (const dir of [...SYSTEM_DIRS, ...NIX_DIRS]) {
		appendReadOnlyDir(args, dir);
	}
	for (const entry of ETC_RO_ENTRIES) {
		const target = path.join("/etc", entry);
		if (existsSync(target)) {
			args.push("--ro-bind", target, target);
		}
	}

	// Devices, process table, and scratch space.
	args.push("--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/var/tmp");

	// $HOME is empty scratch space unless the session started inside it.
	// ~/.pi is re-mounted from the host below, in the allowed-roots loop.
	const home = os.homedir();
	if (!policy.isAllowedCanonical(policy.home)) {
		args.push("--tmpfs", home);
	}

	// The allowed roots, read-write. bwrap creates the mount points, so roots
	// under a tmpfs $HOME still appear at their real host paths.
	for (const root of policy.roots) {
		args.push("--bind", root, root);
	}

	args.push("--chdir", cwd);
	return args;
}

function killTree(child: ReturnType<typeof spawn>): void {
	if (child.pid === undefined) return;
	try {
		process.kill(-child.pid, "SIGKILL");
	} catch {
		// already gone
	}
}

type ExecOptions = {
	onData: (data: Buffer) => void;
	signal?: AbortSignal;
	timeout?: number;
	env?: NodeJS.ProcessEnv;
};

/** Run one command inside the bwrap sandbox. */
function runSandboxed(
	policy: SandboxPolicy,
	command: string,
	cwd: string,
	options: ExecOptions,
): Promise<{ exitCode: number | null }> {
	return new Promise((resolve, reject) => {
		const bwrap = findBwrap();
		const allowUnsafe = process.env.PI_SECURITY_ALLOW_UNSAFE_BASH === "1";

		if (!bwrap && allowUnsafe) {
			// Explicit escape hatch: run on the host, but keep the env filter.
			createLocalBashOperations()
				.exec(command, cwd, { ...options, env: filterEnv(options.env) })
				.then(resolve, reject);
			return;
		}

		const guard = policy.checkPath(cwd, cwd);
		void guard.then((check) => {
			if (!check.ok) {
				options.onData(Buffer.from(`\n${check.reason}\n`));
				resolve({ exitCode: 126 });
				return;
			}

			if (!bwrap) {
				options.onData(
					Buffer.from(
						"\npi-security-sandbox: bash is disabled because bubblewrap (bwrap) is not installed. " +
							"Install bwrap to run shell commands, or set PI_SECURITY_ALLOW_UNSAFE_BASH=1 to " +
							"run commands unsandboxed (not recommended).\n",
					),
				);
				resolve({ exitCode: 127 });
				return;
			}

			const shell = findShell();
			const child = spawn(bwrap, [...bwrapArgs(policy, cwd), "--", shell, "-c", command], {
				cwd,
				env: filterEnv(options.env),
				detached: true,
				stdio: ["ignore", "pipe", "pipe"],
			});

			// Keep the first bytes of output to recognize bwrap startup failures
			// (for example a denied user namespace) and add an actionable hint.
			let outputPrefix = "";
			const onData = (data: Buffer) => {
				if (outputPrefix.length < 256) outputPrefix += data.toString("utf8", 0, 200);
				options.onData(data);
			};
			child.stdout.on("data", onData);
			child.stderr.on("data", onData);

			const onAbort = () => killTree(child);
			options.signal?.addEventListener("abort", onAbort, { once: true });
			// BashOperations.exec receives `timeout` in seconds (the bash tool's raw
			// input), so it must be converted to milliseconds here. Treating it as
			// milliseconds kills every command slower than a few dozen ms.
			let timedOut = false;
			const timer =
				typeof options.timeout === "number" && options.timeout > 0
					? setTimeout(() => {
							timedOut = true;
							killTree(child);
						}, options.timeout * 1000)
					: undefined;

			child.on("error", (error) => {
				clearTimeout(timer);
				options.signal?.removeEventListener("abort", onAbort);
				options.onData(Buffer.from(`\npi-security-sandbox: failed to start sandbox: ${error.message}\n`));
				resolve({ exitCode: 127 });
			});

			child.on("close", (code, signal) => {
				clearTimeout(timer);
				options.signal?.removeEventListener("abort", onAbort);
				// Match the built-in local operations: timeout and abort surface as
				// thrown errors so the bash tool reports "Command timed out after N
				// seconds" / "Command aborted" instead of a cryptic signal exit.
				if (options.signal?.aborted) {
					reject(new Error("aborted"));
					return;
				}
				if (timedOut) {
					reject(new Error(`timeout:${options.timeout ?? ""}`));
					return;
				}
				if (code !== null) {
					if (code !== 0 && outputPrefix.trimStart().startsWith("bwrap:")) {
						options.onData(
							Buffer.from(
								"\npi-security-sandbox: the sandbox itself failed to start (see the bwrap error " +
									"above). On Ubuntu 23.10+ this is usually AppArmor blocking unprivileged user " +
									"namespaces; load contrib/apparmor-bwrap (see README, Troubleshooting). The " +
									"command was NOT run unsandboxed.\n",
							),
						);
					}
					resolve({ exitCode: code });
					return;
				}
				const signalNumber = signal
					? (os.constants.signals as Record<string, number>)[signal]
					: undefined;
				resolve({ exitCode: signalNumber !== undefined ? 128 + signalNumber : 1 });
			});
		});
	});
}

/** Bash operations that run every command inside the bwrap sandbox. */
export function createSandboxedBashOperations(policy: SandboxPolicy): BashOperations {
	return {
		exec: (command, cwd, options) => runSandboxed(policy, command, cwd, options),
	};
}

/** Bash operations that refuse to run anything (for PI_SECURITY_USER_BASH=block). */
export function createBlockedBashOperations(reason: string): BashOperations {
	return {
		exec: (_command, _cwd, options) => {
			options.onData(Buffer.from(`\n${reason}\n`));
			return Promise.resolve({ exitCode: 126 });
		},
	};
}
