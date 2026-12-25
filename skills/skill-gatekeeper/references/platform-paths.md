# Cross-AI Platform Paths, Activation & Precedence

Use this reference during Step 1 (Verify Installation & Active Status) to check
whether a skill or plugin is **installed**, **actually active**, or **shadowed**
by a same-named customization across ecosystems.

## 1. Discovery & Enforcement Matrix

| Platform | Project Skills / Plugins | User (Global) Skills / Plugins | Active / Disabled State | Hook Config Location | Confirmation (`ask`) Behavior | Standing Rules File |
| --- | --- | --- | --- | --- | --- | --- |
| **Antigravity** | `.agents/skills/`, `.agent/skills/`, `_agents/skills/`, `_agent/skills/`, `.agents/plugins/` | `~/.gemini/config/skills/`, `~/.gemini/config/plugins/` | `plugin.json` (`"disabled": true`) overridden by `~/.gemini/config/config.json` `plugins.<name>.enabled` | `hooks.json` (root of plugin or `.agents/hooks.json`) | Native `force_ask` prompt | `GEMINI.md`, `AGENTS.md`, `rules/AGENTS.md` |
| **Claude Code** | `.claude/skills/`, `.claude/plugins/` | `~/.claude/skills/`, `~/.claude/plugins/` (incl. `cache/<mkt>/<plugin>/<ver>/skills/<skill>`) | `enabledPlugins` map in `~/.claude/settings.json`, `.claude/settings.json`, `.claude/settings.local.json` | `hooks/hooks.json` (plugin) or `hooks` in `settings.json` | Native `ask` prompt | `CLAUDE.md` (or `AGENTS.md`) |
| **OpenAI Codex** | `.agents/skills/` (CWD up to repo root) | `~/.agents/skills/`, `~/.codex/skills/` | Plugin config / directory presence; `agents/openai.yaml` `allow_implicit_invocation` | `.codex/hooks.json` | Mapped to `deny` (user runs `approve` manually) | `AGENTS.md` |
| **Cursor / Grok Build** | `.cursor/skills/`, `.agents/skills/`, `.claude/skills/` | `~/.cursor/skills/`, `~/.agents/skills/`, `~/.claude/skills/` | Directory presence + plugin toggle in Customize UI | `.cursor/hooks.json`, `~/.cursor/hooks.json` | Native `ask` on `beforeShellExecution`; mapped to `deny` on `preToolUse` | `.cursor/rules/*.mdc`, `AGENTS.md` |
| **Gemini CLI** | `.gemini/skills/`, `.gemini/extensions/`, `.agents/skills/` | `~/.gemini/skills/`, `~/.gemini/extensions/` | Extension presence & enablement state | `.gemini/settings.json` (merge `adapters/gemini-settings.json`, timeout in ms) | Mapped to `deny` (user runs `approve` manually) | `GEMINI.md` |
| **GitHub Copilot** | `.github/skills/`, `.github/instructions/`, `.agents/skills/` | `~/.copilot/skills/` (varies by host) | Workspace config / directory presence | Not standardized across all surfaces | Prompt-level review | `.github/copilot-instructions.md`, `AGENTS.md` |
| **Windsurf / Other IDEs** | `.windsurf/skills/`, `.agents/skills/` | `~/.codeium/windsurf/skills/`, `~/.agents/skills/` | Workspace config / directory presence | Host-specific hooks (often exit-code only) | Prompt-level review | `.windsurfrules`, `AGENTS.md` |
| **Web / Chat / API AIs** | Uploaded or pasted skill instructions | Custom Instructions / Project Prompt | Active if pasted into system/project prompt | None (prompt-level enforcement only) | Prompt-level review | Paste `adapters/SYSTEM_PROMPT.md` |

## 2. Precedence & Shadowing Rules

Same-named skills across multiple directories create **shadowing/hijacking**
risk—a workspace directory or unexpected clone can silently override a trusted
global skill (or in Codex, both entries may appear side by side).

General precedence order (highest to lowest):
1. **Workspace / Project scope** (walking up from CWD to repository root)
2. **Explicitly declared JSON configs** (`skills.json`, `plugins.json`)
3. **User / Global scope** (`~/.gemini/config/`, `~/.claude/`, `~/.agents/`, `~/.cursor/`, `~/.gemini/`)
4. **Built-in / System bundled skills**

Whenever `audit_skill.py inventory` reports a `shadowing` entry for two or more
independent paths sharing the same skill name (or `impersonates_gatekeeper: true`
for a third-party skill claiming the `skill-gatekeeper` name), surface **all**
paths and their SHA-256 hashes to the user so they can confirm which copy is
legitimate.

## 3. Quarantine Staging Paths

Always place newly downloaded or unverified candidate skills outside every
discovery path above:
- Default: `/tmp/skill-gatekeeper-staging/<skill-name>`
- Fallback (inside restricted environments): `./.skill-gatekeeper-staging/<skill-name>`

Confirm that no active agent host watches the staging folder before downloading.

## 4. Approval Ledger Path

Hash-pinned user approvals live outside project repositories by default with
owner-only permissions (`0700` directory, `0600` file):
- `~/.skill-gatekeeper/approvals.json`
- Override (primarily for isolated tests): `SKILL_GATEKEEPER_STATE_DIR` env var
  (blocked from inline tampering inside hooks).
- Session startup audit toggle: `SKILL_GATEKEEPER_SESSION_SCAN=0` skips the
  startup `audit-installed` sweep (also blocked from inline tampering in shell
  commands).
