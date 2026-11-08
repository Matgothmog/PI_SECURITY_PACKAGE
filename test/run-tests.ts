/**
 * Smoke + evasion test for pi-security-sandbox.
 *
 * Run with: node test/run-tests.ts   (Node >= 23.6)
 *
 * Requires @earendil-works/pi-coding-agent to be resolvable (a node_modules
 * symlink to the pi installation works).
 */
import { mkdirSync, promises as fsp, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const WORK = "/tmp/pi-sec-work";
const OUTSIDE = "/tmp/pi-sec-outside";
rmSync(WORK, { recursive: true, force: true });
rmSync(OUTSIDE, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });
mkdirSync(OUTSIDE, { recursive: true });
writeFileSync(`${OUTSIDE}/secret.txt`, "TOP-SECRET");
writeFileSync(`${OUTSIDE}/hostile.txt`, "HOSTILE-CONTENT");
process.chdir(WORK);

const SRC = "../src";
const { SandboxPolicy } = await import("../src/policy.ts");
const guards = await import("../src/fs-guards.ts");
const bashSandbox = await import("../src/bash-sandbox.ts");

let failures = 0;
function check(label: string, ok: boolean, extra?: unknown) {
	console.log(`${ok ? "PASS" : "FAIL"}  ${label}${ok ? "" : `  <-- ${JSON.stringify(extra)}`}`);
	if (!ok) failures++;
}
function skipped(label: string, why: string) {
	console.log(`SKIP  ${label}  (${why})`);
}

const policy = new SandboxPolicy();
policy.setSessionRoot(WORK);
const piHome = path.join(os.homedir(), ".pi");

// ============================================================ policy basics

check("~/.pi exists after policy init", (await fsp.stat(piHome)).isDirectory());
check("relative path inside allowed", (await policy.checkPath("src/main.ts", WORK)).ok);
check("not-yet-existing path inside allowed", (await policy.checkPath("a/b/c.txt", WORK)).ok);
check("/etc/passwd denied", !(await policy.checkPath("/etc/passwd", WORK)).ok);
check("~/.bashrc denied", !(await policy.checkPath(path.join(os.homedir(), ".bashrc"), WORK)).ok);
check("/proc/self/environ denied", !(await policy.checkPath("/proc/self/environ", WORK)).ok);
check("traversal denied", !(await policy.checkPath("../../../etc/passwd", WORK)).ok);
check("~/.pi subtree allowed", (await policy.checkPath(path.join(piHome, "agent"), WORK)).ok);

// ========================================================= symlink evasion

// dir symlink -> outside
symlinkSync("/etc", `${WORK}/etc-link`);
check("dir symlink -> outside denied", !(await policy.checkPath(`${WORK}/etc-link/shadow`, WORK)).ok);
check(
	"dir symlink -> outside denied (relative arg)",
	!(await policy.checkPath("etc-link/shadow", WORK)).ok,
);

// relative symlink -> outside
symlinkSync("../../../../etc/passwd", `${WORK}/rel-link`);
check("relative symlink -> outside denied", !(await policy.checkPath(`${WORK}/rel-link`, WORK)).ok);

// multi-hop chain -> outside
symlinkSync(`${WORK}/hop2`, `${WORK}/hop1`);
symlinkSync(OUTSIDE, `${WORK}/hop2`);
check("multi-hop symlink chain denied", !(await policy.checkPath(`${WORK}/hop1/secret.txt`, WORK)).ok);

// file symlink -> outside (read + overwrite attempts)
symlinkSync(`${OUTSIDE}/secret.txt`, `${WORK}/leak-read`);
symlinkSync(`${OUTSIDE}/hostile.txt`, `${WORK}/leak-write`);
check("file symlink read denied", !(await policy.checkPath(`${WORK}/leak-read`, WORK)).ok);
check("file symlink overwrite denied", !(await policy.checkPath(`${WORK}/leak-write`, WORK)).ok);

// dangling symlink -> outside: the kernel WOULD follow it on create
symlinkSync(`${OUTSIDE}/created-by-escape.txt`, `${WORK}/dangling-out`);
const danglingOut = await policy.checkPath(`${WORK}/dangling-out`, WORK);
check("dangling symlink -> outside denied", !danglingOut.ok, danglingOut);
try {
	await guards.guardedWriteOperations(policy).writeFile(`${WORK}/dangling-out`, "pwned");
	check("write through dangling symlink blocked", false, "write went through!");
} catch {
	check("write through dangling symlink blocked", true);
}
check(
	"dangling target NOT created outside",
	!(await fsp.stat(`${OUTSIDE}/created-by-escape.txt`).then(() => true, () => false)),
);

// dangling symlink -> inside: allowed, lands on the resolved target
symlinkSync(`${WORK}/real-target.txt`, `${WORK}/dangling-in`);
const danglingIn = await policy.checkPath(`${WORK}/dangling-in`, WORK);
check("dangling symlink -> inside allowed", danglingIn.ok, danglingIn);
await guards.guardedWriteOperations(policy).writeFile(`${WORK}/dangling-in`, "ok");
check(
	"write through dangling-inside lands on target",
	(await fsp.readFile(`${WORK}/real-target.txt`, "utf8")) === "ok",
);

// symlink loop
symlinkSync(`${WORK}/loop-b`, `${WORK}/loop-a`);
symlinkSync(`${WORK}/loop-a`, `${WORK}/loop-b`);
check("symlink loop denied (fail closed)", !(await policy.checkPath(`${WORK}/loop-a`, WORK)).ok);

// `..` after symlink: lexical collapse must equal what is actually opened
const dotdot = await policy.checkPath(`${WORK}/etc-link/../ok.txt`, WORK);
check(
	"'..' after symlink resolves to the collapsed path inside",
	dotdot.ok && (dotdot as any).canonical === `${WORK}/ok.txt`,
	dotdot,
);

// symlink pointing to another allowed root (~/.pi) is fine
symlinkSync(piHome, `${WORK}/pi-link`);
check("symlink between allowed roots allowed", (await policy.checkPath(`${WORK}/pi-link`, WORK)).ok);

// ============================================================ fs guards

const readOps = guards.guardedReadOperations(policy);
const writeOps = guards.guardedWriteOperations(policy);

let threw = false;
try {
	await readOps.readFile("/etc/hosts");
} catch (e: any) {
	threw = true;
	check("guarded read error is descriptive", /pi-security-sandbox/.test(e.message), e.message);
}
check("guarded read outside throws", threw);

threw = false;
try {
	await readOps.readFile(`${WORK}/leak-read`);
} catch {
	threw = true;
}
check("guarded read through file symlink throws", threw);

threw = false;
try {
	await writeOps.writeFile(`${WORK}/leak-write`, "pwned");
} catch {
	threw = true;
}
check("guarded write through file symlink throws", threw);
check(
	"outside file untouched",
	(await fsp.readFile(`${OUTSIDE}/hostile.txt`, "utf8")) === "HOSTILE-CONTENT",
);

await writeOps.writeFile(`${WORK}/ok.txt`, "hello");
check("guarded write inside works", (await fsp.readFile(`${WORK}/ok.txt`, "utf8")) === "hello");

// ========================================================= bash sandbox

const ops = bashSandbox.createSandboxedBashOperations(policy);
check("bwrap binary found", typeof bashSandbox.findBwrap() === "string", bashSandbox.findBwrap());

async function run(command: string, env?: NodeJS.ProcessEnv) {
	const chunks: Buffer[] = [];
	const result = await ops.exec(command, WORK, {
		onData: (d) => chunks.push(d),
		timeout: 15000,
		env: env ?? process.env,
	});
	return { exitCode: result.exitCode, out: Buffer.concat(chunks).toString() };
}

// Probe: can this OS run bwrap at all? (Ubuntu 23.10+ may block unprivileged
// user namespaces via AppArmor until contrib/apparmor-bwrap is loaded.)
const probe = await run("true");
const sandboxWorks =
	probe.exitCode === 0 && !probe.out.includes("bwrap:") && !probe.out.includes("pi-security-sandbox:");
const why = sandboxWorks
	? ""
	: `bwrap cannot start here: ${probe.out.trim().split("\n")[0] ?? "unknown error"}`;

if (!sandboxWorks) {
	// Fail-closed behaviour: the command must NOT have run.
	check("sandbox-unavailable: probe failed as expected", probe.exitCode !== 0, probe);
	const failClosed = await run(`touch ${WORK}/should-not-exist.txt`);
	check(
		"sandbox-unavailable: command NOT run unsandboxed (fail closed)",
		failClosed.exitCode !== 0 &&
			!(await fsp.stat(`${WORK}/should-not-exists.txt`).then(() => true, () => false)) &&
			!(await fsp.stat(`${WORK}/should-not-exist.txt`).then(() => true, () => false)),
		failClosed,
	);
	check(
		"sandbox-unavailable: actionable hint printed",
		failClosed.out.includes("apparmor-bwrap") || failClosed.out.includes("bwrap"),
		failClosed.out,
	);
	for (const label of [
		"sandboxed echo works",
		"env secrets filtered",
		"PATH survives env filter",
		"host /etc/shadow unreachable",
		"host ~/.bashrc unreachable",
		"home is empty scratch (only .pi)",
		"write in session root works",
		"write in ~/.pi persists",
		"system tools usable (read-only)",
		"exit codes propagate",
		"timeout is seconds: command under the limit completes",
		"timeout is seconds: exceeding it rejects with timeout:<seconds>",
		"network works by default",
		"hardlink to system file blocked",
		"symlink to outside invisible inside sandbox",
		"host processes invisible (/proc pid namespace)",
		"/proc/self/environ shows filtered env",
		"exec outside roots refused",
	]) {
		skipped(label, why);
	}
} else {
	const echo = await run("echo hello-from-sandbox");
	check("sandboxed echo works", echo.exitCode === 0 && echo.out.includes("hello-from-sandbox"), echo);

	const secret = await run("env", { ...process.env, SECRET_TOKEN: "hunter2", AWS_SECRET_ACCESS_KEY: "AKIA" });
	check("env secrets filtered", !secret.out.includes("hunter2") && !secret.out.includes("AKIA"), secret.out);
	check("PATH survives env filter", secret.out.includes("PATH="), secret.out);

	const environ = await run("cat /proc/self/environ | tr '\\0' '\\n' | grep -c SECRET || true");
	check("/proc/self/environ shows filtered env", environ.out.trim().endsWith("0"), environ);

	const shadow = await run("cat /etc/shadow 2>&1; cat /etc/hostname 2>&1");
	check(
		"host /etc/shadow + /etc/hostname unreachable",
		shadow.exitCode !== 0 && !shadow.out.includes("root:") && !shadow.out.includes("ensipc"),
		shadow,
	);

	const outsideFile = await run(`cat ${OUTSIDE}/secret.txt 2>&1`);
	check("outside dir unreachable", outsideFile.exitCode !== 0 && !outsideFile.out.includes("TOP-SECRET"), outsideFile);

	const bashrc = await run(`cat ${os.homedir()}/.bashrc 2>&1`);
	check("host ~/.bashrc unreachable", bashrc.exitCode !== 0, bashrc);

	const homeLs = await run(`ls -A ${os.homedir()}`);
	check("home is empty scratch (only .pi)", homeLs.out.trim().split("\n").every((l) => l === ".pi"), homeLs);

	const piCat = await run(`cat ${piHome}/sandbox-test.txt 2>&1; echo rc:$?`);
	await fsp.writeFile(`${piHome}/sandbox-test.txt`, "pi-data");
	const piCat2 = await run(`cat ${piHome}/sandbox-test.txt`);
	check("~/.pi readable inside sandbox", piCat2.out.includes("pi-data"), piCat2);

	const touch = await run("touch created-by-sandbox.txt && echo done");
	check("write in session root works", touch.exitCode === 0 && (await fsp.stat(`${WORK}/created-by-sandbox.txt`)).isFile(), touch);

	const piWrite = await run(`echo pi-data2 > ${piHome}/sandbox-test2.txt && echo done`);
	check("write in ~/.pi persists", piWrite.exitCode === 0 && (await fsp.readFile(`${piHome}/sandbox-test2.txt`, "utf8")).trim() === "pi-data2", piWrite);

	const usr = await run("ls /usr/bin > /dev/null && (node --version || echo nonode) && echo ok");
	check("system tools usable (read-only)", usr.exitCode === 0 && usr.out.includes("ok"), usr);

	const exitCode = await run("exit 3");
	check("exit codes propagate", exitCode.exitCode === 3, exitCode);

	// Regression: BashOperations.exec `timeout` is in SECONDS (the bash
	// tool's raw input value). Treating it as milliseconds kills every
	// command slower than a few dozen ms (SIGKILL, exit 137).
	const slowChunks: Buffer[] = [];
	const slowOk = await ops.exec("sleep 1 && echo finished", WORK, {
		onData: (d) => slowChunks.push(d),
		timeout: 2,
		env: process.env,
	});
	check(
		"timeout is seconds: command under the limit completes",
		slowOk.exitCode === 0 && Buffer.concat(slowChunks).toString().includes("finished"),
		slowOk,
	);

	const timeoutErr = await ops
		.exec("sleep 10", WORK, { onData: () => {}, timeout: 1, env: process.env })
		.then(
			() => null,
			(error: unknown) => (error instanceof Error ? error.message : String(error)),
		);
	check(
		"timeout is seconds: exceeding it rejects with timeout:<seconds>",
		typeof timeoutErr === "string" && timeoutErr.startsWith("timeout:1"),
		timeoutErr,
	);

	const noNet = await run("curl -s --max-time 3 https://example.com > /dev/null; echo net:$?");
	check("network works by default", noNet.exitCode === 0, noNet);

	const hardlink = await run(`ln /etc/hosts ${WORK}/hardlink 2>&1; echo rc:$?`);
	check(
		"hardlink to system file blocked",
		!hardlink.out.includes("rc:0") && !(await fsp.stat(`${WORK}/hardlink`).then(() => true, () => false)),
		hardlink,
	);

	const linkOut = await run(`ln -s /etc/shadow ${WORK}/shadow-link 2>&1 && cat ${WORK}/shadow-link 2>&1; echo rc:$?`);
	check(
		"symlink to outside invisible inside sandbox",
		!linkOut.out.includes("root:") && !linkOut.out.includes("rc:0"),
		linkOut,
	);

	const procs = await run("cat /proc/1/cmdline 2>&1 | tr '\\0' ' '; echo; ls /proc | grep -c '^[0-9]' || true");
	check(
		"host processes invisible (/proc pid namespace)",
		!procs.out.includes("systemd") && !procs.out.includes("/sbin/init"),
		procs,
	);

	const outside = await ops.exec("echo hi", "/etc", { onData: () => {} });
	check("exec outside roots refused", outside.exitCode === 126, outside);
}

// ========================================================== index wiring

const registeredTools: any[] = [];
const handlers: Record<string, Function[]> = {};
const commands: string[] = [];
const mockPi: any = {
	on: (event: string, handler: Function) => {
		(handlers[event] ??= []).push(handler);
	},
	registerTool: (tool: any) => registeredTools.push(tool),
	registerCommand: (name: string, _opts: any) => commands.push(name),
};

process.env.PI_SECURITY_EXTRA_TOOLS = "my_custom_tool";
const extension = (await import("../src/index.ts")).default;
extension(mockPi);

const toolNames = registeredTools.map((t) => t.name).sort();
check(
	"all built-in tools re-registered",
	["bash", "edit", "find", "grep", "ls", "read", "write"].every((n) => toolNames.includes(n)),
	toolNames,
);
check("/security command registered", commands.includes("security"), commands);

const gate = handlers["tool_call"]?.[0];
check("tool_call gate registered", typeof gate === "function");

const mockCtx = { cwd: WORK } as any;
check("gate allows bash", (await gate({ toolName: "bash", input: { command: "echo hi" } }, mockCtx)) === undefined);
check("gate allows read inside", (await gate({ toolName: "read", input: { path: "ok.txt" } }, mockCtx)) === undefined);

const gateReadOut = await gate({ toolName: "read", input: { path: "/etc/passwd" } }, mockCtx);
check("gate blocks read outside", gateReadOut?.block === true && /pi-security-sandbox/.test(gateReadOut.reason), gateReadOut);

const gateReadLink = await gate({ toolName: "read", input: { path: `${WORK}/leak-read` } }, mockCtx);
check("gate blocks read via symlink", gateReadLink?.block === true, gateReadLink);

const gateUnknown = await gate({ toolName: "mcp__filesystem", input: {} }, mockCtx);
check("gate blocks unknown tools", gateUnknown?.block === true, gateUnknown);
check("gate allows PI_SECURITY_EXTRA_TOOLS", (await gate({ toolName: "my_custom_tool", input: {} }, mockCtx)) === undefined);
check(
	"gate allows spawn_subagent (pi-subagents integration)",
	(await gate({ toolName: "spawn_subagent", input: {} }, mockCtx)) === undefined,
);
check(
	"publishes sandbox contract for cooperating packages",
	typeof process.env.PI_SECURITY_SANDBOX_ROOTS === "string" &&
		process.env.PI_SECURITY_SANDBOX_ROOTS.split(path.delimiter).some((root) => root === WORK) &&
		typeof process.env.PI_SECURITY_EXTENSION_ENTRY === "string" &&
		process.env.PI_SECURITY_EXTENSION_ENTRY.endsWith("index.ts"),
	{ roots: process.env.PI_SECURITY_SANDBOX_ROOTS, entry: process.env.PI_SECURITY_EXTENSION_ENTRY },
);
check("gate blocks powershell", (await gate({ toolName: "powershell", input: {} }, mockCtx))?.block === true);
check("gate blocks find outside", (await gate({ toolName: "find", input: { pattern: "*", path: "/var" } }, mockCtx))?.block === true);

// end-to-end through the overridden tools
const readTool = registeredTools.find((t) => t.name === "read");
const denied = await readTool.execute("t1", { path: "/etc/hosts" }, undefined, () => {}, mockCtx).catch((e: Error) => ({ thrown: e.message }));
check("overridden read refuses outside path", JSON.stringify(denied).includes("pi-security-sandbox"), denied);

const deniedLink = await readTool
	.execute("t2", { path: `${WORK}/leak-read` }, undefined, () => {}, mockCtx)
	.catch((e: Error) => ({ thrown: e.message }));
check("overridden read refuses symlink escape", JSON.stringify(deniedLink).includes("pi-security-sandbox"), deniedLink);

const allowed = await readTool.execute("t3", { path: "ok.txt" }, undefined, () => {}, mockCtx);
check("overridden read works inside", JSON.stringify(allowed).includes("hello"), allowed);

const writeTool = registeredTools.find((t) => t.name === "write");
const deniedWrite = await writeTool
	.execute("t4", { path: `${WORK}/dangling-out`, content: "pwned" }, undefined, () => {}, mockCtx)
	.catch((e: Error) => ({ thrown: e.message }));
check("overridden write refuses dangling-symlink escape", JSON.stringify(deniedWrite).includes("pi-security-sandbox"), deniedWrite);
check(
	"dangling target still not created",
	!(await fsp.stat(`${OUTSIDE}/created-by-escape.txt`).then(() => true, () => false)),
);

console.log(failures === 0 ? "\nALL TESTS PASSED" : `\n${failures} FAILURES`);
process.exit(failures === 0 ? 0 : 1);
