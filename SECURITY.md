# Security Policy & Threat Model

## Scope & Defense-in-Depth Architecture

`skill-gatekeeper` reduces the risk of installing, activating, or executing
untrusted agent skills and plugins with unnecessary or dangerous permissions.
It combines three layers:

1. **Deterministic lifecycle hooks (`gatekeeper_hook.py` + `shell_parser.py`)**
   — Enforce quarantine-first installation, block risky direct writes and shell
   mutations (POSIX shell, PowerShell, Windows CMD, and inline interpreters)
   into active skill/plugin directories, verify exact bundle SHA-256 hashes
   before copying or executing scripts, protect gatekeeper files and host
   settings, warn on active unapproved risky skills at session start, and
   **remind first (`ask`)** before writing or executing suspicious high-risk
   local scripts/pipelines in the user's own workspace so the user always
   decides.
2. **Read-only static auditor (`audit_skill.py` + `rules.py`)** — Scans entire
   bundles (never just `SKILL.md`), detects multilingual prompt-injection and
   bypass attempts (English, Simplified/Traditional Chinese, Japanese, Korean,
   Spanish, French, German, Russian), hidden Unicode smuggling, escaping
   symlinks, oversized unverifiable files (>2 MiB), active hooks/MCP configs,
   and risky patterns across POSIX, PowerShell/Windows CMD, Python, JS/TS/Node,
   PHP, Ruby, Perl, Go, Rust, Java, and Lua. Annotates each finding with its
   exact source context (`frontmatter`, `code_block`, `prose`, `script`,
   `active_component`, `bundle`) and pins approvals to exact SHA-256 hashes in
   `~/.skill-gatekeeper/approvals.json` (`0700`/`0600`).
3. **Standing rules & skill runbook (`SKILL.md`, `rules/AGENTS.md`, `adapters/*.md`)**
   — Guide semantic least-privilege comparison and provide policy enforcement
   even on AI hosts without lifecycle hooks or shell access.

## Enforcement Split: Active Skill Dirs vs. User's Own Local Workspace

- **Active skill/plugin directories & gatekeeper self-protection**: Strict
  hard-`deny` on risky or unverified writes, copies, links, or script runs
  until quarantined, audited, and explicitly hash-approved.
- **User's own local workspace**: Normal development commands and scripts pass
  silently (`allow`). When a local file write, local script execution, or local
  shell pipeline touches active skill/config/ledger paths with mutation
  primitives, assembles sensitive paths indirectly, or uses obfuscated/remote
  download-and-execute patterns (`curl | sh`, `iwr | iex`, `base64 -d | bash`,
  `powershell -EncodedCommand`, `certutil -urlcache`), `skill-gatekeeper`
  **reminds first (`ask`)** and lets the user decide whether to proceed.

## Honest Limitations (Read Carefully)

`skill-gatekeeper` is a **static tripwire and permission-gating layer**, **not**
an OS sandbox or kernel-level confinement mechanism:

- **Not a sandbox**: If an agent already has unrestricted arbitrary code
  execution in the same OS user account (for example, running a compiled binary
  or heavily obfuscated custom code that avoids all static signatures),
  OS-level isolation (containers, VMs, restricted OS accounts) is still
  required for hard containment.
- **Static parsing limits**: Quote-aware POSIX/PowerShell/CMD parsing and
  PowerShell UTF-16LE `-EncodedCommand` decoding close common bypasses, but
  sufficiently obfuscated logic can still evade static pattern matching. That
  is why every bundled executable script is flagged for human review before
  approval.
- **Host-dependent hook enforcement**: Hard blocking only applies on platforms
  where lifecycle hooks are supported and configured (Antigravity, Claude Code,
  OpenAI Codex, Cursor, Gemini CLI). On chat/web/API AIs or hosts without hook
  support, enforcement relies on prompt-level adherence (`adapters/SYSTEM_PROMPT.md`).
- **Per-platform confirmation prompts**: Antigravity (`force_ask`), Claude Code
  (`ask`), and Cursor `beforeShellExecution` (`ask`) support interactive user
  confirmation directly from hooks. OpenAI Codex, Gemini CLI, and Cursor
  `preToolUse` do not enforce an interactive `ask` decision, so
  `gatekeeper_hook.py` maps confirmation-gated actions to `deny` and instructs
  the user to run the exact command manually in their own terminal if they
  choose to proceed.
- **Why approvals are NOT HMAC-signed**: Storing an HMAC key on the same local
  filesystem accessible to the same OS user gives false security, because any
  process running as that user could read the key and forge valid signatures.
  Instead, `skill-gatekeeper` protects `~/.skill-gatekeeper/approvals.json` via
  file permissions (`0700`/`0600`), hook-level self-protection, local-script
  remind-first checks, and standalone confirmation-gated `audit_skill.py approve`.

## Safe Updates & Maintenance

Because `gatekeeper_hook.py` blocks AI agents from editing `skill-gatekeeper`
files, hooks, or host security configs directly, **update or uninstall
`skill-gatekeeper` manually outside the agent** (from your own terminal or file
manager).

## Reporting a Vulnerability or Bypass

If you find a false negative, hook bypass, or security issue:
- Open a GitHub Security Advisory or issue at
  https://github.com/aqqsz889-spec/skill-gatekeeper/issues with a minimal
  reproduction payload, platform name, and expected vs. actual output.
- Do not include live credentials or real tokens in bug reports.
