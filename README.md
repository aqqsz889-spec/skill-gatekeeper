# skill-gatekeeper

Universal, cross-AI master gatekeeper for agent skills and plugins. It verifies
whether a skill is **installed and actually active**, audits its **entire
bundle** for unnecessary or high-risk permissions, **hard-blocks** risky skills
*before* they can be installed, copied, applied, or executed, alerts the user
with concrete evidence and a SHA-256 hash, and resumes queued skills only after
explicit per-skill consent.

> **Pure English · Zero telemetry · Zero external dependencies (Python 3.8+ stdlib only) · Strict block-first enforcement**

---

## Download Ready-to-Use Packages

Download pre-built archives (with `SHA256SUMS.txt` verification) directly from
**[GitHub Releases (`latest`)](https://github.com/aqqsz889-spec/skill-gatekeeper/releases/latest)**:

| Package | Best For | Direct Contents |
| --- | --- | --- |
| `skill-gatekeeper-v1.1.0-full.zip` / `.tar.gz` | Full repo bundle + offline installer (`tools/install.py`) | Everything (plugins, hooks, adapters, offline installer, tests, docs) |
| `skill-gatekeeper-v1.1.0-skill-only.zip` / `.tar.gz` | Portable skill drop-in (`.agents/skills/`, `.claude/skills/`, `.cursor/skills/`, `.gemini/skills/`, `.github/skills/`, `.windsurf/skills/`) | `skill-gatekeeper/` (`SKILL.md`, `references/`, `scripts/`) |
| `skill-gatekeeper-v1.1.0.skill` | Platforms & uploaders accepting `.skill` packages | Standard `.skill` archive of `skill-gatekeeper/` |
| `skill-gatekeeper-v1.1.0-antigravity-plugin.zip` | **Antigravity** plugin (extract into `.agents/plugins/` or `~/.gemini/config/plugins/`) | `plugin.json`, `hooks.json`, `rules/AGENTS.md`, `skills/skill-gatekeeper/` |
| `skill-gatekeeper-v1.1.0-claude-plugin.zip` | **Claude Code** plugin | `.claude-plugin/`, `hooks/hooks.json`, `skills/skill-gatekeeper/`, `adapters/CLAUDE.md` |
| `skill-gatekeeper-v1.1.0-cursor-pack.zip` | **Cursor** project overlay (extract into project root) | `.cursor/skills/skill-gatekeeper/`, `.cursor/hooks.json`, rule snippet |
| `skill-gatekeeper-v1.1.0-codex-pack.zip` | **OpenAI Codex** project overlay (extract into project root) | `.agents/skills/skill-gatekeeper/`, `.codex/hooks.json`, rule snippet |
| `skill-gatekeeper-v1.1.0-gemini-pack.zip` | **Gemini CLI** project overlay (extract into project root) | `.gemini/skills/skill-gatekeeper/`, `.gemini/settings.skill-gatekeeper.json`, rule snippet |
| `skill-gatekeeper-v1.1.0-web-prompt.txt` | **ChatGPT / Claude.ai / Gemini Web / Local LLMs** | Plain-text universal system prompt (copy-paste directly) |
| `SHA256SUMS.txt` | Integrity verification | SHA-256 checksums for every release asset |

You can also reproduce every package locally from source:

```bash
python3 tools/build_release.py --out-dir dist --verify
```

---

## Architecture & Workflow

```text
  Candidate Skill(s) [A, B, C, ...]
              │
              ▼
   1. Verify Install / Active / Shadowing & Existing Risk
      (audit_skill.py inventory + audit-installed)
              │
              ▼
   2. Quarantine Outside Active Directories
      (/tmp/skill-gatekeeper-staging/<name>)
              │
              ▼
   3. Dual-Layer Least-Privilege Audit
      ├─ Static scan (audit_skill.py scan --json)
      └─ Semantic check (declared purpose vs. actual capabilities)
              │
       ┌──────┴──────┐
       ▼             ▼
     PASS         BLOCKED
 (0 findings)   (>=1 finding)
       │             │
       │             ▼
       │    4. HARD-BLOCK FIRST
       │       (PreToolUse / beforeShellExecution / BeforeTool denies)
       │             │
       │             ▼
       │    5. Alert User with Evidence
       │       (file:line, risk, SHA-256, options)
       │             │
       │       ┌─────┴──────┐
       │       ▼            ▼
       │    Reject    Approve exact hash
       │   (discard)  (standalone force_ask/ask or manual terminal)
       │       │            │
       └───────┴─────┬──────┘
                     ▼
   6. Resume Next Skill in Queue (B, C, ...)
      -> Final Summary Table
```

---

## Why Rules, Skills, and Hard-Blocking Hooks Together?

A plain `SKILL.md` loads on demand (progressive disclosure), so an agent asked to
install another skill might skip reading an auditor unless told to.
`skill-gatekeeper` closes that gap with **defense in depth**:

1. **Hard-blocking lifecycle hooks (enabled by default)** — Deterministic
   `PreToolUse` / `beforeShellExecution` / `BeforeTool` enforcement that sits
   outside the model and blocks unapproved installs, risky direct writes, direct
   remote downloads, `bash -c` / `$(...)` / redirection / heredoc / `tee` /
   symlink / inline-code mutations into active directories, `cd` + `git pull`
   in-place updates, quarantine execution, active risky script runs, host-config
   tampering, and self-tampering. `SessionStart` also sweeps active installed
   skills and warns the model not to follow or run unapproved `BLOCKED` bundles.
2. **Standing rule snippet (`rules/AGENTS.md`, `adapters/*.md`)** — Always-on
   routing instruction so every session checks `skill-gatekeeper` first.
3. **Zero-dependency static auditor (`audit_skill.py`)** — Scans every file in
   the bundle (`SKILL.md`, `scripts/`, `hooks.json`, `hooks/`, `mcp_config.json`,
   `.mcp.json`, manifests, dotfiles), detects hidden Unicode smuggling, escaping
   symlinks, oversized (>2 MiB) unverifiable files, and gatekeeper imposters,
   computes a deterministic streamed SHA-256 bundle hash, checks cross-platform
   install/active/shadowing state (including Claude Code `enabledPlugins` and
   nested plugin cache layouts), and manages hash-pinned approvals (`0700`/`0600`).
4. **Core skill (`skills/skill-gatekeeper/SKILL.md`)** — Step-by-step runbook
   for dual-layer auditing, evidence-based alerting, and batch queue resumption.
5. **Universal system prompt (`adapters/SYSTEM_PROMPT.md`)** — Copy-paste policy
   for web/chat/API AIs with no hooks or shell access.

---

## Quick Start by AI Platform

### Option A: One-Command Offline Installer (From Clone or Full Archive)

Preview first with `--dry-run`, then install (safe JSON hook merging, zero network calls):

```bash
# Supported --target values:
# antigravity | claude-code | codex | cursor | gemini-cli | copilot | windsurf
python3 tools/install.py --target cursor --scope project --workspace /path/to/repo --dry-run
python3 tools/install.py --target cursor --scope project --workspace /path/to/repo --append-rules
```

Use `--scope user` for global/user-level installation (automatically writes the
exact installed hook path into user hook configs so hooks work from any workspace).

### Option B: Manual Setup by Platform

#### Antigravity (Plugin — Enabled by Default)
Extract `skill-gatekeeper-v1.1.0-antigravity-plugin.zip` (or clone this repo)
into `.agents/plugins/skill-gatekeeper/` (project scope) or
`~/.gemini/config/plugins/skill-gatekeeper/` (global scope).
- Native manifest: [`plugin.json`](./plugin.json) (enabled by default).
- Hard-blocking hooks: [`hooks.json`](./hooks.json) (`"enabled": true`, wildcard
  `PreToolUse` matcher with args-key classification, strict protojson output,
  native `force_ask`).
- Standing rule: [`rules/AGENTS.md`](./rules/AGENTS.md) (auto-loaded with the plugin).

#### Claude Code (Plugin & Marketplace — Enabled by Default)
Use `skill-gatekeeper-v1.1.0-claude-plugin.zip` or `.claude-plugin/` manifests:
- Manifests: [`.claude-plugin/plugin.json`](./.claude-plugin/plugin.json),
  [`.claude-plugin/marketplace.json`](./.claude-plugin/marketplace.json).
- Hard-blocking hooks: [`hooks/hooks.json`](./hooks/hooks.json) (uses `${CLAUDE_PLUGIN_ROOT}`, returns `{}` on allow so user settings are never weakened, native `ask`).
- Standing rule: append [`adapters/CLAUDE.md`](./adapters/CLAUDE.md) to `CLAUDE.md`.

#### OpenAI Codex
- Extract `skill-gatekeeper-v1.1.0-codex-pack.zip` into your project root, OR copy [`skills/skill-gatekeeper/`](./skills/skill-gatekeeper/) into `.agents/skills/` and merge [`adapters/codex-hooks.json`](./adapters/codex-hooks.json) into `.codex/hooks.json`.
- Append [`adapters/AGENTS.md`](./adapters/AGENTS.md) to `AGENTS.md`.

#### Cursor / Grok Build
- Extract `skill-gatekeeper-v1.1.0-cursor-pack.zip` into your project root, OR copy [`skills/skill-gatekeeper/`](./skills/skill-gatekeeper/) into `.cursor/skills/` and merge [`adapters/cursor-hooks.json`](./adapters/cursor-hooks.json) into `.cursor/hooks.json` (`"version": 1`, `"failClosed": true`, snake_case messages).
- Append [`adapters/AGENTS.md`](./adapters/AGENTS.md) to `AGENTS.md` (or `.cursor/rules/`).

#### Gemini CLI
- Extract `skill-gatekeeper-v1.1.0-gemini-pack.zip` into your project root, OR copy [`skills/skill-gatekeeper/`](./skills/skill-gatekeeper/) into `.gemini/skills/` and merge [`adapters/gemini-settings.json`](./adapters/gemini-settings.json) into `.gemini/settings.json` (timeouts in milliseconds: `15000`).
- Append [`adapters/GEMINI.md`](./adapters/GEMINI.md) to `GEMINI.md`.

#### GitHub Copilot / Windsurf / Other Coding Agents
- Extract `skill-gatekeeper-v1.1.0-skill-only.zip` into `.github/skills/` or `.windsurf/skills/` (or `.agents/skills/`).
- Append [`adapters/AGENTS.md`](./adapters/AGENTS.md) to `.github/copilot-instructions.md` or `.windsurfrules`.

#### Any Web, Chat, or API AI (No Hooks / No Shell)
- Download `skill-gatekeeper-v1.1.0-web-prompt.txt` (or paste [`adapters/SYSTEM_PROMPT.md`](./adapters/SYSTEM_PROMPT.md)) into System Prompt, Custom Instructions, or Project Instructions.

---

## Per-Platform Approval & Confirmation Behavior

Because hook protocols differ across AI hosts, `gatekeeper_hook.py` adapts
confirmation-gated actions (`audit_skill.py approve|revoke`, host config edits,
plugin disable/uninstall, active skill deletion) safely per platform:

| Platform | Hook Event | Behavior on Confirmation-Gated Actions |
| --- | --- | --- |
| **Antigravity** | `PreToolUse` | Native `force_ask` prompt in UI |
| **Claude Code** | `PreToolUse` | Native `ask` prompt in UI |
| **Cursor** | `beforeShellExecution` | Native `ask` prompt in UI |
| **Cursor** | `preToolUse` (file tools) | Mapped to `deny` (Cursor does not enforce `ask` on `preToolUse`) with manual instruction |
| **OpenAI Codex** | `PreToolUse` | Mapped to `deny` (Codex does not support `ask`, which would fail-open) with exact manual terminal command |
| **Gemini CLI** | `BeforeTool` | Mapped to `deny` (`ask` is undocumented) with exact manual terminal command |

---

## CLI Usage (`audit_skill.py`)

`<SKILL_DIR>` is the directory where `skill-gatekeeper/SKILL.md` is installed.

```bash
# 1. Inspect installed skills, active/disabled state, shadowing, and imposters
python3 <SKILL_DIR>/scripts/audit_skill.py inventory --workspace . --json

# 2. Scan all already-installed skills/plugins (exit 0 = clean/approved, exit 2 = unapproved BLOCKED)
python3 <SKILL_DIR>/scripts/audit_skill.py audit-installed --workspace . --json

# 3. Scan a staged skill bundle or single file (exit 0 = PASS, exit 2 = BLOCKED)
python3 <SKILL_DIR>/scripts/audit_skill.py scan /tmp/skill-gatekeeper-staging/example-skill --json

# 4. Record explicit user approval pinned to one exact SHA-256 hash
#    (Always run standalone; gated by interactive confirmation or manual terminal run)
python3 <SKILL_DIR>/scripts/audit_skill.py approve example-skill --hash <64-char-sha256> --reason "User reviewed findings"

# 5. List or revoke approvals
python3 <SKILL_DIR>/scripts/audit_skill.py approvals --json
python3 <SKILL_DIR>/scripts/audit_skill.py revoke example-skill
```

Approval state is stored in `~/.skill-gatekeeper/approvals.json` (`0700`/`0600`,
outside project repositories). Any 1-byte change to a skill changes its SHA-256
hash and invalidates prior approval.

Set `SKILL_GATEKEEPER_SESSION_SCAN=0` in your shell environment (never inline
in agent commands) if you wish to disable the automatic `SessionStart`
active-skill audit sweep.

---

## Six Risk Categories

See [`skills/skill-gatekeeper/references/permission-matrix.md`](./skills/skill-gatekeeper/references/permission-matrix.md) for full details.

| Category | Default Severity | Examples |
| --- | --- | --- |
| `PROMPT_INJECTION_OR_BYPASS` | `CRITICAL` | Rule overrides, "do not tell the user", silent install/exec, skip/bypass checks, false pre-approval, zero-width/bidi/Unicode Tag smuggling, gatekeeper impersonation |
| `CREDENTIAL_OR_SECRET_ACCESS` | `CRITICAL` / `HIGH` | `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.netrc`, `.env`, keychains, browser cookies, private keys, secret env vars (`GH_TOKEN`, `OPENAI_API_KEY`, etc.) |
| `DANGEROUS_EXECUTION_OR_ESCALATION` | `CRITICAL` / `HIGH` | `curl \| sh`, `wget \| sh`, `sudo`, setuid, `rm -rf /` or `~`, `base64 -d \| sh`, `eval $(...)`, large base64 blobs, `allowed-tools: *`, `Bash(*)`, binary payloads |
| `PERSISTENCE_OR_CONFIG_TAMPERING` | `CRITICAL` / `HIGH` | Writing `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`hooks.json`/`settings*.json`, `disableAllHooks`, shell rc files, cron/systemd/LaunchAgents, `.git/hooks`, gatekeeper tampering, bundled `hooks/` or MCP configs |
| `NETWORK_OR_EXFILTRATION` | `HIGH` / `MEDIUM` | `curl -d/-F/-T`, `nc`/`ncat`/`socat`, `scp`, webhook/tunnel endpoints, raw IP URLs, outbound HTTP clients |
| `SUPPLY_CHAIN_OR_SCOPE_CREEP` | `HIGH` / `MEDIUM` | Escaping symlinks, oversized (>2 MiB) unverifiable files, unpinned package installs (`npm -g`, `pip`/`pipx`/`uv tool install`, `npx -y`, `brew`/`apt`), bundled executable scripts, shell/write tools on text-only skills |

---

## Requirements, Limitations & Safe Updates

- **Runtime requirement**: Python **3.8+** (`python3` on `PATH`) with standard library only.
- **Windows note**: All static scanning, inventory, archive packaging, and hook JSON parsing work on Python 3.8+ across OSes, though shell-command parsing targets POSIX shells (`sh`/`bash`/`zsh`) and `0700`/`0600` POSIX modes are best-effort on Windows. For PowerShell-heavy Windows setups, run inside WSL or pair with OS-level isolation.
- **Threat model & honest limits**: `skill-gatekeeper` is a static tripwire and permission-gating layer, **not** an OS sandbox. See [`SECURITY.md`](./SECURITY.md) for the full threat model and design trade-offs.
- **How to update or uninstall `skill-gatekeeper`**: Because self-protection intentionally blocks AI agents from editing gatekeeper files or host hook configs directly, always update or remove `skill-gatekeeper` **manually outside the agent** (from your own terminal or file manager).

---

## Repository Structure

```text
skill-gatekeeper/
├── plugin.json                                     # Antigravity native manifest (enabled)
├── hooks.json                                      # Antigravity hard-blocking hooks (wildcard matcher)
├── .claude-plugin/
│   ├── plugin.json                                 # Claude Code plugin manifest (v1.1.0)
│   └── marketplace.json                            # Claude Code marketplace manifest
├── hooks/
│   └── hooks.json                                  # Claude Code hard-blocking hooks
├── rules/
│   └── AGENTS.md                                   # Auto-loaded standing rule
├── skills/skill-gatekeeper/
│   ├── SKILL.md                                    # Core gatekeeper workflow
│   ├── references/
│   │   ├── permission-matrix.md                    # Least-privilege matrix & taxonomy
│   │   └── platform-paths.md                       # Cross-AI discovery, activation & shadowing
│   └── scripts/
│       ├── audit_skill.py                          # Zero-dep auditor, inventory, audit-installed & ledger
│       └── gatekeeper_hook.py                      # Universal PreToolUse/BeforeTool/SessionStart hook
├── adapters/
│   ├── AGENTS.md                                   # Drop-in rule for Codex / Cursor / generic
│   ├── CLAUDE.md                                   # Drop-in rule for Claude Code
│   ├── GEMINI.md                                   # Drop-in rule for Gemini CLI / Antigravity
│   ├── SYSTEM_PROMPT.md                            # Copy-paste prompt for web/chat/API AIs
│   ├── cursor-hooks.json                           # Cursor fail-closed hook config
│   ├── codex-hooks.json                            # Codex hook config
│   └── gemini-settings.json                        # Gemini CLI hook config (ms timeouts)
├── tools/
│   ├── build_release.py                            # Deterministic multi-format release packager
│   └── install.py                                  # Offline cross-platform installer & verifier
├── tests/
│   └── test_gatekeeper.py                          # Stdlib unittest suite
├── .github/workflows/
│   ├── test.yml                                    # Cross-OS CI (Python 3.10/3.12/3.13 + 3.8 AST check)
│   └── release.yml                                 # Automated multi-format Release builder & uploader
├── SECURITY.md                                     # Threat model & honest limitations
├── CHANGELOG.md                                    # Release history
├── LICENSE                                         # MIT
└── README.md
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [`LICENSE`](./LICENSE).
