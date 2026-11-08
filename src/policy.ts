/**
 * pi-security-sandbox - access policy
 *
 * The agent may read and write exactly two kinds of places:
 *
 *   1. the folder the pi session was started in
 *   2. ~/.pi (the pi agent folder at the root of the user home, created if missing)
 *
 * Everything else on the machine is out of bounds. Inside the allowed roots
 * the agent may do whatever it wants. Extra roots can be allowed with
 * PI_SECURITY_EXTRA_ROOTS (path-delimiter separated).
 */

import { existsSync, lstatSync, mkdirSync, promises as fsp, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export type PathCheck =
	| { ok: true; canonical: string }
	| { ok: false; reason: string };

/** Split an environment variable into a list of non-empty entries. */
function envList(name: string, separator: string): string[] {
	return (process.env[name] ?? "")
		.split(separator)
		.map((entry) => entry.trim())
		.filter(Boolean);
}

/**
 * Resolve a path as far as it exists: the deepest existing ancestor is
 * realpath'd (so symlinks cannot smuggle access out of the sandbox) and the
 * not-yet-existing remainder is appended lexically.
 *
 * Returns null when the path cannot be resolved safely (dangling symlink in a
 * traversed position, symlink loop, absurd link chain). Callers must treat
 * null as "deny": a dangling symlink is still followed by the kernel on
 * open/create, so it must be resolved like any other link.
 */
async function canonicalize(target: string, seen: Set<string> = new Set()): Promise<string | null> {
	const tail: string[] = [];
	let current = target;
	for (;;) {
		if (seen.has(current)) return null; // symlink loop
		seen.add(current);
		if (seen.size > 64) return null; // absurd link chain
		try {
			const real = await fsp.realpath(current);
			return tail.length === 0 ? real : path.resolve(real, ...tail.slice().reverse());
		} catch {
			// realpath failed. If this component is a dangling symlink, the kernel
			// would still follow it on open/create, so resolve the link text
			// instead of treating the component as new.
			try {
				const stats = await fsp.lstat(current);
				if (stats.isSymbolicLink()) {
					// Nothing is reachable through a dangling link.
					if (tail.length > 0) return null;
					const link = await fsp.readlink(current);
					return canonicalize(path.resolve(path.dirname(current), link), seen);
				}
			} catch {
				// Not a symlink either: the component simply does not exist.
			}
			const parent = path.dirname(current);
			if (parent === current) {
				return path.resolve(target);
			}
			tail.push(path.basename(current));
			current = parent;
		}
	}
}

function canonicalSync(target: string): string {
	try {
		return realpathSync(target);
	} catch {
		return path.resolve(target);
	}
}

function isInside(root: string, target: string): boolean {
	return target === root || target.startsWith(root + path.sep);
}

export class SandboxPolicy {
	/** Canonical allowed roots, outermost first. */
	#roots: string[] = [];
	#sessionRoot: string | undefined;
	#home: string;
	#piHome: string;
	#extraRoots: string[];

	constructor() {
		this.#home = canonicalSync(os.homedir());
		this.#piHome = canonicalSync(path.join(os.homedir(), ".pi"));
		// The user asked for ~/.pi to exist at the root of the user home.
		try {
			mkdirSync(this.#piHome, { recursive: true });
		} catch {
			// Keep going: checks below still treat it as an allowed root.
		}
		this.#extraRoots = envList("PI_SECURITY_EXTRA_ROOTS", path.delimiter).map((entry) =>
			canonicalSync(entry),
		);
		this.#setSessionRoot(process.cwd());
	}

	/** The folder the session was started in. */
	get sessionRoot(): string {
		return this.#sessionRoot ?? process.cwd();
	}

	/** Canonical path of the user home directory. */
	get home(): string {
		return this.#home;
	}

	/** All allowed roots (session folder, ~/.pi, PI_SECURITY_EXTRA_ROOTS). */
	get roots(): readonly string[] {
		return this.#roots;
	}

	/** Update the session root (called on session start / reload with the session cwd). */
	setSessionRoot(cwd: string): void {
		this.#setSessionRoot(cwd);
	}

	#setSessionRoot(cwd: string): void {
		this.#sessionRoot = canonicalSync(cwd);
		this.#rebuild();
	}

	#rebuild(): void {
		const candidates = [
			this.#sessionRoot,
			this.#piHome,
			...this.#extraRoots,
		].filter((entry): entry is string => Boolean(entry));
		const sorted = [...new Set(candidates)].sort();
		// Keep only outermost roots: anything nested under another root is redundant.
		this.#roots = sorted.filter(
			(candidate) => !sorted.some((other) => other !== candidate && isInside(other, candidate)),
		);
	}

	/** Synchronous containment check against a path that is already canonical. */
	isAllowedCanonical(canonicalPath: string): boolean {
		return this.#roots.some((root) => isInside(root, canonicalPath));
	}

	/**
	 * Check a tool-supplied path against the policy. Relative paths resolve
	 * against `baseDir`. Symlinks (including dangling ones) are resolved before
	 * the containment test so a link inside the sandbox cannot reach outside of
	 * it. Returns the canonical path the caller must use for the real access.
	 */
	async checkPath(inputPath: string, baseDir: string): Promise<PathCheck> {
		const target = path.resolve(baseDir, inputPath);
		const canonical = await canonicalize(target);
		if (canonical !== null && this.isAllowedCanonical(canonical)) {
			return { ok: true, canonical };
		}
		return {
			ok: false,
			reason:
				`pi-security-sandbox: access denied. "${inputPath}" resolves to ` +
				`"${canonical ?? "(unresolvable link)"}", which is outside the allowed roots (${this.#roots.join(", ")}). ` +
				`Only the session folder and ~/.pi are accessible.`,
		};
	}

	/** Human readable policy summary for the /security command. */
	describe(): string {
		return [
			"pi-security-sandbox is active",
			"",
			"Allowed roots (read + write):",
			...this.#roots.map((root) => `  ${root}`),
		].join("\n");
	}
}
