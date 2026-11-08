/**
 * pi-security-sandbox - guarded filesystem operations
 *
 * Every filesystem-touching built-in tool is re-registered with these
 * operations. Each operation re-checks the path against the policy before it
 * touches the disk, so even a later extension mutating tool arguments cannot
 * reach outside the allowed roots through these tools.
 */

import { constants, promises as fsp } from "node:fs";
import type {
	EditOperations,
	GrepOperations,
	LsOperations,
	ReadOperations,
	WriteOperations,
} from "@earendil-works/pi-coding-agent";
import type { SandboxPolicy } from "./policy.ts";

/**
 * Throw a policy error unless the path is inside the allowed roots.
 * Returns the canonical path; the real access must use it, never the raw
 * input, so the checked path and the opened path cannot diverge.
 */
async function assertAllowed(policy: SandboxPolicy, absolutePath: string): Promise<string> {
	const check = await policy.checkPath(absolutePath, absolutePath);
	if (!check.ok) {
		throw new Error(check.reason);
	}
	return check.canonical;
}

/** Minimal image sniffing so the read tool can return image blocks safely. */
async function sniffImageMime(absolutePath: string): Promise<string | null> {
	let handle: fsp.FileHandle | undefined;
	try {
		handle = await fsp.open(absolutePath, "r");
		const head = Buffer.alloc(12);
		const { bytesRead } = await handle.read(head, 0, 12, 0);
		if (bytesRead < 4) return null;
		if (head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) {
			return "image/png";
		}
		if (head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) {
			return "image/jpeg";
		}
		if (head.toString("latin1", 0, 4) === "GIF8") {
			return "image/gif";
		}
		if (
			head.toString("latin1", 0, 4) === "RIFF" &&
			head.toString("latin1", 8, 12) === "WEBP"
		) {
			return "image/webp";
		}
		if (head.toString("latin1", 0, 2) === "BM") {
			return "image/bmp";
		}
		return null;
	} catch {
		return null;
	} finally {
		await handle?.close();
	}
}

export function guardedReadOperations(policy: SandboxPolicy): ReadOperations {
	return {
		async readFile(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			return fsp.readFile(canonical);
		},
		async access(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			await fsp.access(canonical, constants.R_OK);
		},
		async detectImageMimeType(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			return sniffImageMime(canonical);
		},
	};
}

export function guardedWriteOperations(policy: SandboxPolicy): WriteOperations {
	return {
		async writeFile(absolutePath, content) {
			const canonical = await assertAllowed(policy, absolutePath);
			await fsp.writeFile(canonical, content, "utf8");
		},
		async mkdir(dir) {
			const canonical = await assertAllowed(policy, dir);
			await fsp.mkdir(canonical, { recursive: true });
		},
	};
}

export function guardedEditOperations(policy: SandboxPolicy): EditOperations {
	return {
		async readFile(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			return fsp.readFile(canonical);
		},
		async writeFile(absolutePath, content) {
			const canonical = await assertAllowed(policy, absolutePath);
			await fsp.writeFile(canonical, content, "utf8");
		},
		async access(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			await fsp.access(canonical, constants.R_OK | constants.W_OK);
		},
	};
}

export function guardedGrepOperations(policy: SandboxPolicy): GrepOperations {
	return {
		async isDirectory(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			return (await fsp.stat(canonical)).isDirectory();
		},
		async readFile(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			return fsp.readFile(canonical, "utf8");
		},
	};
}

export function guardedLsOperations(policy: SandboxPolicy): LsOperations {
	return {
		async exists(absolutePath) {
			try {
				const canonical = await assertAllowed(policy, absolutePath);
				await fsp.access(canonical);
				return true;
			} catch {
				return false;
			}
		},
		async stat(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			const stats = await fsp.stat(canonical);
			return { isDirectory: () => stats.isDirectory() };
		},
		async readdir(absolutePath) {
			const canonical = await assertAllowed(policy, absolutePath);
			return fsp.readdir(canonical);
		},
	};
}
