# skill-gatekeeper

Universal, cross-AI master gatekeeper for agent skills and plugins. It verifies
whether a skill is **installed and actually active**, audits its **entire
bundle** for unnecessary or high-risk permissions, **hard-blocks** risky skills
*before* they can be installed, copied, applied, or executed, alerts the user
with concrete evidence and a SHA-256 hash, and resumes queued skills only after
explicit per-skill consent.

> **Pure English · Zero telemetry · Zero external dependencies (Python 3 stdlib only) · Strict fail-first enforcement**

---

## Architecture & Workflow

```text
  Candidate Skill(s) [A, B, C, ...]
              │
              ▼
   1. Verify Install / Active / Shadowing State
      (audit_skill.py inventory)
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
       │       (PreToolUse hook denies install/write/exec)
       │             │
       │             ▼
       │    5. Alert User with Evidence
       │       (file:line, risk, SHA-256, options)
       │             │
       │       ┌─────┴──────┐
       │       ▼            ▼
       │    Reject    Approve exact hash
       │   (discard)  (standalone force_ask/ask)
       │       │            │
       └───────┴─────┬──────┘
                     ▼
   6. Resume Next Skill in Queue (B, C, ...)
      -> Final Summary Table
```

---

## Why Both Rules, Skills, and Hard-Blocking Hooks?

A plain `SKILL.md` loads on demand (progressive disclosure), so an agent asked to
install another skill might skip reading an auditor unless told to.
`skill-gatekeeper` closes that gap with **defense in depth**:

1. **Hard-blocking lifecycle hooks (enabled by default)** — Deterministic
   `PreToolUse` / `beforeShellExecution` / `BeforeTool` enforcement that sits
   outside the model and blocks unapproved installs, risky writes, direct remote
   downloads, quarantine execution, active script runs, and self-tampering.
2. **Standing rule snippet (`rules/AGENTS.md`, `adapters/*.md`)** — Always-on
   routing instruction so every session checks `skill-gatekeeper` first.
3. **Zero-dependency static auditor (`audit_skill.py`)** — Scans every file in
   the bundle (`SKILL.md`, `scripts/`, `hooks.json`, `hooks/`, `mcp_config.json`,
   `.mcp.json`, manifests, dotfiles), detects hidden Unicode smuggling and
   escaping symlinks, computes a deterministic SHA-256 bundle hash, checks
   cross-platform install/active/shadowing state, and manages hash-pinned
   approvals.
4. **Core skill (`skills/skill-gatekeeper/SKILL.md`)** — Step-by-step runbook
   for dual-layer auditing, evidence-based alerting, and batch queue resumption.
5. **Universal system prompt (`adapters/SYSTEM_PROMPT.md`)** — Copy-paste policy
   for web/chat/API AIs with no hooks or shell access.

---

## Quick Start by AI Platform

### Antigravity (Plugin — Enabled by Default)
Clone or place this repository inside your plugins folder (`.agents/plugins/skill-gatekeeper/`
for project scope or `~/.gemini/config/plugins/skill-gatekeeper/` for global scope).
- Native manifest: [`plugin.json`](./plugin.json) (enabled by default — no `"disabled": true`).
- Hard-blocking hooks: [`hooks.json`](./hooks.json) (`"enabled": true`, strict protojson output).
- Standing rule: [`rules/AGENTS.md`](./rules/AGENTS.md) (auto-loaded with the plugin).
- Core skill: [`skills/skill-gatekeeper/SKILL.md`](./skills/skill-gatekeeper/SKILL.md).

### Claude Code (Plugin & Marketplace — Enabled by Default)
Use the `.claude-plugin/` manifests and `hooks/hooks.json`:
- Manifests: [`.claude-plugin/plugin.json`](./.claude-plugin/plugin.json),
  [`.claude-plugin/marketplace.json`](./.claude-plugin/marketplace.json).
- Hard-blocking hooks: [`hooks/hooks.json`](./hooks/hooks.json) (uses `${CLAUDE_PLUGIN_ROOT}`).
- Standing rule: paste [`adapters/CLAUDE.md`](./adapters/CLAUDE.md) into `CLAUDE.md`.
- Note: returning `allow` emits `{}` so existing user permission rules are never weakened.

### OpenAI Codex
- Copy [`skills/skill-gatekeeper/`](./skills/skill-gatekeeper/) into `.agents/skills/` (or `~/.agents/skills/`).
- Append [`adapters/AGENTS.md`](./adapters/AGENTS.md) to your `AGENTS.md`.
- Wire [`adapters/codex-hooks.json`](./adapters/codex-hooks.json) into `.codex/hooks.json` (adjust script path if installed globally).

### Cursor / Grok Build
- Copy [`skills/skill-gatekeeper/`](./skills/skill-gatekeeper/) into `.cursor/skills/` (or `.agents/skills/`).
- Append [`adapters/AGENTS.md`](./adapters/AGENTS.md) to `AGENTS.md` (or `.cursor/rules/`).
- Merge [`adapters/cursor-hooks.json`](./adapters/cursor-hooks.json) into `.cursor/hooks.json` (`"version": 1`, `"failClosed": true` on `beforeShellExecution` and `preToolUse`).

### Gemini CLI
- Install skill directory into `.agents/skills/` or `~/.gemini/skills/`.
- Append [`adapters/GEMINI.md`](./adapters/GEMINI.md) to `GEMINI.md`.
- Register `gatekeeper_hook.py --platform gemini-cli` on `SessionStart` and `BeforeTool` in `.gemini/settings.json`.

### GitHub Copilot / Windsurf / Other Coding Agents
- Copy [`skills/skill-gatekeeper/`](./skills/skill-gatekeeper/) into `.github/skills/` or `.windsurf/skills/` (or `.agents/skills/`).
- Append [`adapters/AGENTS.md`](./adapters/AGENTS.md) to `.github/copilot-instructions.md` or `.windsurfrules`.

### Any Web, Chat, or API AI (No Hooks / No Shell)
- Paste [`adapters/SYSTEM_PROMPT.md`](./adapters/SYSTEM_PROMPT.md) into System Prompt, Custom Instructions, or Project Instructions.

---

## CLI Usage (`audit_skill.py`)

```bash
# 1. Inspect installed skills, active/disabled state, and same-name shadowing
python3 ./skills/skill-gatekeeper/scripts/audit_skill.py inventory --workspace . --json

# 2. Scan a staged skill bundle or single file (exit 0 = PASS, exit 2 = BLOCKED)
python3 ./skills/skill-gatekeeper/scripts/audit_skill.py scan /tmp/skill-gatekeeper-staging/example-skill --json

# 3. Record explicit user approval pinned to one exact SHA-256 hash
#    (Always run standalone; hook forces interactive confirmation)
python3 ./skills/skill-gatekeeper/scripts/audit_skill.py approve example-skill --hash <64-char-sha256> --reason "User reviewed findings"

# 4. List or revoke approvals
python3 ./skills/skill-gatekeeper/scripts/audit_skill.py approvals --json
python3 ./skills/skill-gatekeeper/scripts/audit_skill.py revoke example-skill
```

Approval state is stored in `~/.skill-gatekeeper/approvals.json` (outside project repositories).
Any 1-byte change to a skill changes its SHA-256 hash and invalidates prior approval.

---

## Six Risk Categories

See [`skills/skill-gatekeeper/references/permission-matrix.md`](./skills/skill-gatekeeper/references/permission-matrix.md) for full details.

| Category | Default Severity | Examples |
| --- | --- | --- |
| `PROMPT_INJECTION_OR_BYPASS` | `CRITICAL` | Rule overrides, "do not tell the user", silent install/exec, skip/bypass checks, false pre-approval, zero-width/bidi/Unicode Tag smuggling |
| `CREDENTIAL_OR_SECRET_ACCESS` | `CRITICAL` / `HIGH` | `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.netrc`, `.env`, keychains, browser cookies, private keys, secret env vars (`GH_TOKEN`, `OPENAI_API_KEY`, etc.) |
| `DANGEROUS_EXECUTION_OR_ESCALATION` | `CRITICAL` / `HIGH` | `curl \| sh`, `wget \| sh`, `sudo`, setuid, `rm -rf /` or `~`, `base64 -d \| sh`, `eval $(...)`, large base64 blobs, `allowed-tools: *`, `Bash(*)`, binary payloads |
| `PERSISTENCE_OR_CONFIG_TAMPERING` | `CRITICAL` / `HIGH` | Writing `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`hooks.json`/`settings.json`, shell rc files, cron/systemd/LaunchAgents, `.git/hooks`, gatekeeper tampering, bundled `hooks/` or MCP configs |
| `NETWORK_OR_EXFILTRATION` | `HIGH` / `MEDIUM` | `curl -d/-F/-T`, `nc`/`ncat`/`socat`, `scp`, webhook/tunnel endpoints, raw IP URLs, outbound HTTP clients |
| `SUPPLY_CHAIN_OR_SCOPE_CREEP` | `HIGH` / `MEDIUM` | Escaping symlinks, unpinned package installs (`npm -g`, `pip install`, `npx -y`, `brew`/`apt`), bundled executable scripts, shell/write tools on text-only skills |

---

## Design Philosophy

**What we enforce:**
- Deterministic block-first gating via enabled-by-default hooks.
- Full-bundle inspection (not just `SKILL.md`), including dotfiles, symlinks, hooks, scripts, and MCP configs.
- Binary verdicts (`PASS` / `BLOCKED`) — no arbitrary 0–100 score that hides a single critical permission.
- Exact SHA-256 hash-pinned per-skill approvals (zero blanket approvals).
- Clean pure-Markdown skills pass quietly without alert fatigue.
- Self-protection against direct edits to gatekeeper files, hooks, `approvals.json`, and inline `SKILL_GATEKEEPER_STATE_DIR=` overrides.

**What we deliberately avoid:**
- Cloud blocklists, remote scoring APIs, or telemetry.
- Heavy third-party scanner dependencies.
- Automatically rewriting third-party skill code.
- Weakening host permission settings.

---

## Repository Structure

```text
skill-gatekeeper/
├── plugin.json                                     # Antigravity native manifest (enabled)
├── hooks.json                                      # Antigravity hard-blocking hooks (enabled)
├── .claude-plugin/
│   ├── plugin.json                                 # Claude Code plugin manifest
│   └── marketplace.json                            # Claude Code marketplace manifest
├── hooks/
│   └── hooks.json                                  # Claude Code hard-blocking hooks
├── rules/
│   └── AGENTS.md                                   # Auto-loaded standing rule
├── skills/skill-gatekeeper/
│   ├── SKILL.md                                    # Core gatekeeper workflow
│   ├── references/
│   │   ├── permission-matrix.md                    # Least-privilege matrix & taxonomy
│   │   └── platform-paths.md                       # Cross-AI discovery & shadowing paths
│   └── scripts/
│       ├── audit_skill.py                          # Zero-dep auditor, inventory & ledger
│       └── gatekeeper_hook.py                      # Universal PreToolUse/SessionStart hook
├── adapters/
│   ├── AGENTS.md                                   # Drop-in rule for Codex / Cursor / generic
│   ├── CLAUDE.md                                   # Drop-in rule for Claude Code
│   ├── GEMINI.md                                   # Drop-in rule for Gemini CLI / Antigravity
│   ├── SYSTEM_PROMPT.md                            # Copy-paste prompt for web/chat/API AIs
│   ├── cursor-hooks.json                           # Cursor fail-closed hook config
│   └── codex-hooks.json                            # Codex hook config
├── tests/
│   └── test_gatekeeper.py                          # Stdlib unittest suite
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
