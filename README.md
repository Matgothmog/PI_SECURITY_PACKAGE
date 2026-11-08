# pi-security-sandbox

A [pi](https://github.com/earendil-works/pi) extension that confines everything the
**agent** (the LLM) can read or write to exactly two places:

1. **the folder the session was started in**
2. **`~/.pi`** (created if it does not exist at the root of the user home)

Inside those roots the agent may do whatever it wants. Outside of them it gets
**nothing** — no reads, no writes, no shell access. This way a prompt injection or
a curious model cannot pull secrets, keys, or other files from the rest of the
machine into the conversation.

## How it works

Three enforcement layers (defense in depth):

| Layer | What it does |
|---|---|
| Guarded file tools | `read`, `write`, `edit`, `grep`, `ls` are re-registered with guarded operations. Every path is re-checked (symlink-safe, resolved through `realpath`) at the moment of access. |
| `tool_call` gate | Blocks any call whose path is outside the roots, and any tool that is not on the allowlist — so MCP servers or third-party tools cannot read the machine either. |
| Sandboxed `bash` | Every command runs inside a [bubblewrap](https://github.com/containers/bubblewrap) (`bwrap`) namespace that mounts only the allowed roots read-write. The system is visible read-only (`/usr`, libraries, minimal `/etc`) so normal tools work; `$HOME` is an empty tmpfs and `/tmp` is fresh tmpfs. The environment is filtered, so host credentials in env vars never reach the model. |

`find` only lists file names and runs `fd` without following symlinks; its search
path is checked by the gate before it executes. `codemode` runs in a QuickJS
sandbox without filesystem access, and the tools it calls go through the same gate.

## Works with pi-subagents

This sandbox is designed to compose with the other packages in this workspace:

- `spawn_subagent` (pi-subagents) is on the tool allowlist: the agent may
  delegate work to subagents.
- Subagent children are confined to the **same sandbox**. On load this
  extension publishes a cooperation contract in the environment:

  | Variable | Meaning |
  |---|---|
  | `PI_SECURITY_SANDBOX_ROOTS` | path-delimited confinement roots (session folder, `~/.pi`, extras) |
  | `PI_SECURITY_EXTENSION_ENTRY` | absolute path of this extension's entry file |

  pi-subagents reads both: it bakes the roots into each child's generated
  guardian extension (hard deny outside them, on top of the profile rules)
  and reloads this extension inside the child (`-e`), so subagent bash also
  runs in the bubblewrap sandbox and its file tools are guarded. The child's
  tool allowlist is passed via `PI_SECURITY_EXTRA_TOOLS`, so the gate accepts
  exactly what the profile grants plus the `report_subagent_result` report
  tool. When the contract variables are absent, pi-subagents still enforces
  the profile rules on its own.

## Install on pi

### From GitHub

```bash
# SSH (uses your SSH key)
pi install git:git@github.com:OWNER/pi-security-sandbox@v1.0.0

# HTTPS (uses gh auth setup-git or your git credential helper)
pi install git:github.com/OWNER/pi-security-sandbox@v1.0.0
```

Private repositories work: pi runs the normal `git` command line, so your own
credentials (SSH key in `ssh-agent`, or `gh auth setup-git` / a credential
helper) are used.

**Pin the ref.** Use a tag (`@v1.0.0`) or a commit hash (`@<sha>`), never a
branch. A configured git ref is pinned: `pi update --extensions` reconciles the
checkout but does not move it, so updates only happen when you bump the tag.
Review the diff on every update — this extension is a security boundary.

Other options:

```bash
pi -e git:git@github.com:OWNER/pi-security-sandbox@v1.0.0  # try for one invocation
pi install git:... --local                                 # declare in .pi/settings.json (per project)
pi list                                                    # show configured packages
pi remove git:...                                          # uninstall
```

The declaration is written to `~/.pi/agent/settings.json` (all projects) unless
you pass `--local`.

### From a local checkout

```bash
pi install /home/matgothmog/3A/PI_CONFIG/SECURITY_PACKAGE
```

### Manual / development install

Copy or symlink this directory into `~/.pi/agent/extensions/`:

```bash
mkdir -p ~/.pi/agent/extensions
ln -s "$PWD" ~/.pi/agent/extensions/pi-security-sandbox
```

Then restart pi (or run `/reload`).

### Shell access requires bubblewrap

```bash
sudo apt install bubblewrap        # Debian/Ubuntu
sudo pacman -S bubblewrap          # Arch
```

Without `bwrap`, file tools still work but `bash` is blocked (fail closed).
On Ubuntu 23.10+ also load the AppArmor profile — see Troubleshooting.

## Troubleshooting

**`bwrap: setting up uid map: Permission denied`** — Ubuntu 23.10+ sets
`kernel.apparmor_restrict_unprivileged_userns=1`, so AppArmor blocks bubblewrap's
user namespace setup. Load the profile shipped in `contrib/`:

```bash
sudo cp contrib/apparmor-bwrap /etc/apparmor.d/bwrap
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

(To remove: `sudo apparmor_parser -R /etc/apparmor.d/bwrap`.) Until then the
extension stays fail-closed: `bash` is refused rather than run unsandboxed.

## Check it

Inside pi, run:

```
/security
```

It shows the allowed roots, probes the bash sandbox live, and lists the tool
allowlist. There is also a test suite that includes symlink-escape scenarios:

```bash
node test/run-tests.ts        # Node >= 23.6
```

## Configuration

All optional, via environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `PI_SECURITY_EXTRA_ROOTS` | *(empty)* | Extra allowed roots, path-delimiter separated (`:` on Linux) |
| `PI_SECURITY_EXTRA_TOOLS` | *(empty)* | Extra allowed tool names (comma separated), e.g. `mcp__files` |
| `PI_SECURITY_ENV_ALLOW` | *(empty)* | Extra env var names sandboxed bash may see (comma separated) |
| `PI_SECURITY_NETWORK` | `on` | `off` cuts network access for sandboxed bash |
| `PI_SECURITY_USER_BASH` | `allow` | `allow`, `sandbox` (route `!` commands through bwrap), or `block` |
| `PI_SECURITY_ALLOW_UNSAFE_BASH` | *(unset)* | `1` runs bash unsandboxed when bwrap is missing (defeats the purpose; escape hatch only) |

Default tool allowlist: `read`, `write`, `edit`, `bash`, `grep`, `find`, `ls`,
`codemode`, `tool_search`. Everything else (including `powershell` and `mcp__*`
tools) is blocked at call time.

## What is guaranteed (and how)

- **Symlinks cannot escape.** Every path is resolved with `realpath` before the
  containment check, including **dangling symlinks** (which the kernel would
  still follow on create) and multi-hop chains; symlink loops fail closed. The
  filesystem tools then perform the access on that same canonical path, so the
  checked path and the opened path cannot diverge (no `link/..` tricks).
- **Shell commands cannot reach the machine.** Inside the bwrap namespace the
  outside paths simply do not exist: no `$HOME` contents, no `/etc/shadow`, no
  host `/proc` processes (own pid namespace), no host `/tmp`. Symlinks created
  inside point at nothing. Hardlinks to the read-only system files are blocked
  by `fs.protected_hardlinks` (standard on modern kernels).
- **Environment secrets cannot leak.** Sandbox commands only see a small
  allowlist of env vars, so `env` cannot dump API keys into the conversation.
- **Other tools cannot smuggle access.** Only the allowlisted tools run; every
  call (including nested calls from codemode scripts) hits the `tool_call` gate.

## Notes and limitations

- **The sandbox protects against the model, not against your own code.** Other
  extensions, MCP servers, and pi itself run with your full user permissions.
  Review what you load (see pi's `docs/security.md`).
- Sandboxed bash keeps only innocuous environment variables (`PATH`, `HOME`,
  `USER`, `TERM`, `LANG`, `LC_*`, `PI_*`, …). Add names with
  `PI_SECURITY_ENV_ALLOW` if a tool inside the sandbox needs more.
- Writes under `$HOME` (outside `~/.pi`) go to a tmpfs and vanish when the
  command finishes. `/tmp` is tmpfs per command, so pi's "full output saved to
  /tmp/..." hints are not readable by the agent — that is intentional.
- `!` / `!!` shell commands are typed by **you**, so they run unrestricted by
  default (their output still enters the conversation). Set
  `PI_SECURITY_USER_BASH=sandbox` or `block` to change that.
- Extension-level enforcement is best-effort hardening, not an OS security
  boundary on its own. The bash layer (bwrap) is the real OS boundary; the tool
  layers close the paths around it. For maximum isolation run pi itself inside a
  container or VM as well.
- Classic TOCTOU races (a path swapped for a symlink between check and open)
  require an attacker who can already write inside the allowed roots during the
  session; that is outside this threat model.
- The read-only system files the sandbox exposes (`/usr`, `/etc/passwd`,
  `/etc/ssl`, …) are readable by design so normal tools work; they contain no
  user data.

## Development

Plain TypeScript, no build step and no runtime dependencies; pi loads it through
`jiti`:

```bash
pi -e ./src/index.ts
```

## License

MIT
