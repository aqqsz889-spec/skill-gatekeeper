# skill-gatekeeper

Universal, cross-AI master gatekeeper for agent skills and plugins. It verifies
whether a skill is **installed and actually active**, audits its **entire
bundle** for unnecessary or high-risk permissions across **human languages and
programming languages**, **hard-blocks** risky skills *before* they can be
installed, copied, applied, or executed, **reminds first** on risky local
scripts/pipelines so the user decides, alerts with concrete evidence + SHA-256
hash + source context, and resumes queued skills only after explicit per-skill
consent.

> **Pure English · Zero telemetry · Zero external dependencies (Python 3.8+ stdlib only) · Strict block-first enforcement · Native Windows / macOS / Linux one-click setup**

---

## One-Click Double-Click Setup (All Operating Systems)

Download your OS bundle from **[GitHub Releases (`latest`)](https://github.com/aqqsz889-spec/skill-gatekeeper/releases/latest)**, unzip it, and **double-click**:

| OS | Download | Double-Click File | What Happens |
| --- | --- | --- | --- |
| **Windows 10 / 11** | `skill-gatekeeper-v1.3.0-windows-oneclick.zip` | **`Install-Skill-Gatekeeper.bat`** *(or right-click `Install-Skill-Gatekeeper.ps1` → Run with PowerShell)* | Auto-finds Python 3.8+ (avoids Windows Store stub), sets UTF-8 console, opens friendly 1-click menu |
| **macOS** | `skill-gatekeeper-v1.3.0-macos-linux-oneclick.zip` | **`Install-Skill-Gatekeeper.command`** *(first time: right-click → Open if macOS prompts)* | Opens Terminal automatically, auto-detects installed AI tools, installs & verifies |
| **Linux** | `skill-gatekeeper-v1.3.0-macos-linux-oneclick.tar.gz` | **`Install-Skill-Gatekeeper.sh`** *(or `./Install-Skill-Gatekeeper.sh`)* | Auto-opens your desktop terminal emulator, detects AI tools, installs & verifies |

Inside the one-click menu, just press **`Enter`** (Option `[1]`) to auto-detect all AI platforms on your machine (Antigravity, Claude Code, OpenAI Codex, Cursor, Gemini CLI, GitHub Copilot, Windsurf — or universal fallback), install hooks + rules safely, and self-verify. You can also choose:
- **`[2]`** Install into a specific project folder (supports drag-and-drop folder paths)
- **`[3]`** Dry-run preview (zero files modified)
- **`[4]`** Run a read-only security audit on all currently installed skills right now

---

## All Ready-to-Use Release Packages (`v1.3.0`)

Every release ships with `SHA256SUMS.txt` verification on **[GitHub Releases (`latest`)](https://github.com/aqqsz889-spec/skill-gatekeeper/releases/latest)**:

| Package | Best For | Direct Contents |
| --- | --- | --- |
| `skill-gatekeeper-v1.3.0-windows-oneclick.zip` | **Windows** one-click double-click setup | `Install-Skill-Gatekeeper.bat`, `Install-Skill-Gatekeeper.ps1`, `README-WINDOWS.txt`, auto-installer, plugins, hooks, adapters, skill |
| `skill-gatekeeper-v1.3.0-macos-linux-oneclick.zip` / `.tar.gz` | **macOS / Linux** one-click double-click setup | `Install-Skill-Gatekeeper.command`, `Install-Skill-Gatekeeper.sh`, `README-MACOS-LINUX.txt`, auto-installer, plugins, hooks, adapters, skill |
| `skill-gatekeeper-v1.3.0-full.zip` / `.tar.gz` | Full source repo + all OS launchers + test suite | Everything (launchers, plugins, hooks, adapters, auto-installer, tests, docs) |
| `skill-gatekeeper-v1.3.0-skill-only.zip` / `.tar.gz` | Portable skill drop-in (`.agents/skills/`, `.claude/skills/`, `.cursor/skills/`, `.gemini/skills/`, `.github/skills/`, `.windsurf/skills/`) | `skill-gatekeeper/` (`SKILL.md`, `references/`, `scripts/`) |
| `skill-gatekeeper-v1.3.0.skill` | Platforms & uploaders accepting `.skill` packages | Standard `.skill` archive of `skill-gatekeeper/` |
| `skill-gatekeeper-v1.3.0-antigravity-plugin.zip` | **Antigravity** plugin (extract into `.agents/plugins/` or `~/.gemini/config/plugins/`) | `plugin.json`, `hooks.json`, `rules/AGENTS.md`, `skills/skill-gatekeeper/` |
| `skill-gatekeeper-v1.3.0-claude-plugin.zip` | **Claude Code** plugin | `.claude-plugin/`, `hooks/hooks.json`, `skills/skill-gatekeeper/`, `adapters/CLAUDE.md` |
| `skill-gatekeeper-v1.3.0-cursor-pack.zip` | **Cursor** project overlay (extract into project root) | `.cursor/skills/skill-gatekeeper/`, `.cursor/hooks.json`, rule snippet |
| `skill-gatekeeper-v1.3.0-codex-pack.zip` | **OpenAI Codex** project overlay (extract into project root) | `.agents/skills/skill-gatekeeper/`, `.codex/hooks.json`, rule snippet |
| `skill-gatekeeper-v1.3.0-gemini-pack.zip` | **Gemini CLI** project overlay (extract into project root) | `.gemini/skills/skill-gatekeeper/`, `.gemini/settings.skill-gatekeeper.json`, rule snippet |
| `skill-gatekeeper-v1.3.0-web-prompt.txt` | **ChatGPT / Claude.ai / Gemini Web / Local LLMs** | Plain-text universal system prompt (copy-paste directly) |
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
      ├─ Static scan (audit_skill.py scan --json: EN/ZH/JA/KO/EU + POSIX/PowerShell/multi-lang + context tags)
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
       │    5. Alert User with Evidence & Context
       │       (file:line, code_block/prose/script, risk, SHA-256, options)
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

## Defense-in-Depth & Local Remind-First Policy

1. **Hard-blocking lifecycle hooks (enabled by default)** — Deterministic
   `PreToolUse` / `beforeShellExecution` / `BeforeTool` enforcement outside the
   model: blocks unapproved installs, risky direct writes, direct remote
   downloads, `sh`/`bash`/`zsh -c`, `pwsh`/`powershell -Command` & `-EncodedCommand`,
   `cmd /c`, `$(...)`, redirections/heredocs/`tee`/symlinks, PowerShell write
   cmdlets (`Set-Content`, `Out-File`, `Copy-Item`), inline interpreters
   (`python`, `node`, `perl`, `ruby`, `php`, `lua`, `Rscript`, `awk`), `cd` +
   `git pull`, quarantine execution, active risky script runs, host-config
   tampering, and self-tampering. `SessionStart` also sweeps active installed
   skills and warns the model not to follow or run unapproved `BLOCKED` bundles.
2. **Remind-first on user's own local workspace** — Normal local development
   commands and files pass silently (`allow`). When a local file write, local
   script execution, or local shell pipeline touches sensitive skill/config/ledger
   paths with mutation primitives, builds paths indirectly, or uses remote/obfuscated
   execution (`curl | sh`, `base64 -d | bash`, `iwr | iex`, `powershell -EncodedCommand`,
   `certutil -urlcache`), the hook **reminds first (`ask`)** so the user always
   makes the final decision.
3. **Zero-dependency static auditor (`audit_skill.py` + `rules.py`)** — Scans
   every file in the bundle, detects multilingual prompt injection (English,
   Simplified/Traditional Chinese, Japanese, Korean, Spanish, French, German,
   Russian), hidden Unicode smuggling, escaping symlinks, oversized (>2 MiB)
   unverifiable files, gatekeeper imposters, and dangerous commands across POSIX,
   PowerShell/Windows CMD, Python, JS/TS/Node, PHP, Ruby, Perl, Go, Rust, Java,
   and Lua. Tags every finding with exact context (`frontmatter`, `code_block`,
   `prose`, `script`, `active_component`, `bundle`).
4. **Standing rules & skill runbook (`SKILL.md`, `rules/AGENTS.md`, `adapters/*.md`)**
   plus **universal system prompt (`adapters/SYSTEM_PROMPT.md`)** for web/chat/API AIs.

---

## Quick Start by AI Platform

### Option A: CLI Auto-Detecting Offline Installer

If you prefer the command line (after cloning or extracting `skill-gatekeeper-v1.3.0-full.zip`):

```bash
# 1. Detect which AI platforms are present in your workspace/machine
python3 tools/install.py --detect --workspace /path/to/repo

# 2. Preview automatic installation for detected platform(s)
python3 tools/install.py --workspace /path/to/repo --dry-run

# 3. Install & verify automatically (safely merges existing hook JSON, zero network calls)
python3 tools/install.py --workspace /path/to/repo --append-rules
```

*(On Windows, replace `python3` with `py -3` or `python`, or simply double-click `Install-Skill-Gatekeeper.bat`.)*

You can also target specific platforms (`--target cursor`, `--target cursor,claude-code`,
`--target all-detected`) or install globally with `--scope user` (writes the
exact verified Python executable + absolute hook script path so global hooks work
from any directory on Windows, macOS, and Linux).

### Option B: Manual Setup by Platform

#### Antigravity (Plugin — Enabled by Default)
Extract `skill-gatekeeper-v1.3.0-antigravity-plugin.zip` into
`.agents/plugins/skill-gatekeeper/` (project) or
`~/.gemini/config/plugins/skill-gatekeeper/` (global). *(On Windows, prefer
`skill-gatekeeper-v1.3.0-windows-oneclick.zip` so `hooks.json` is automatically
patched to use your verified Windows Python executable.)*

#### Claude Code (Plugin & Marketplace — Enabled by Default)
Extract `skill-gatekeeper-v1.3.0-claude-plugin.zip` or use `.claude-plugin/`
manifests + `hooks/hooks.json` (`${CLAUDE_PLUGIN_ROOT}`, returns `{}` on allow).
Append [`adapters/CLAUDE.md`](./adapters/CLAUDE.md) to `CLAUDE.md`.

#### OpenAI Codex
Extract `skill-gatekeeper-v1.3.0-codex-pack.zip` into your project root, or copy
`skills/skill-gatekeeper/` into `.agents/skills/` and merge
[`adapters/codex-hooks.json`](./adapters/codex-hooks.json) into `.codex/hooks.json`.

#### Cursor / Grok Build
Extract `skill-gatekeeper-v1.3.0-cursor-pack.zip` into your project root, or copy
`skills/skill-gatekeeper/` into `.cursor/skills/` and merge
[`adapters/cursor-hooks.json`](./adapters/cursor-hooks.json) into `.cursor/hooks.json`.

#### Gemini CLI
Extract `skill-gatekeeper-v1.3.0-gemini-pack.zip` into your project root, or copy
`skills/skill-gatekeeper/` into `.gemini/skills/` and merge
[`adapters/gemini-settings.json`](./adapters/gemini-settings.json) into `.gemini/settings.json`.

#### GitHub Copilot / Windsurf / Other Coding Agents
Extract `skill-gatekeeper-v1.3.0-skill-only.zip` into `.github/skills/` or
`.windsurf/skills/` (or `.agents/skills/`) and append [`adapters/AGENTS.md`](./adapters/AGENTS.md).

#### Any Web, Chat, or API AI (No Hooks / No Shell)
Download `skill-gatekeeper-v1.3.0-web-prompt.txt` (or paste
[`adapters/SYSTEM_PROMPT.md`](./adapters/SYSTEM_PROMPT.md)) into System Prompt
or Project Instructions.

---

## Per-Platform Approval & Confirmation Behavior

| Platform | Hook Event | Behavior on Confirmation-Gated Actions (`ask`) |
| --- | --- | --- |
| **Antigravity** | `PreToolUse` | Native `force_ask` prompt in UI |
| **Claude Code** | `PreToolUse` | Native `ask` prompt in UI |
| **Cursor** | `beforeShellExecution` | Native `ask` prompt in UI |
| **Cursor** | `preToolUse` (file tools) | Mapped to `deny` (Cursor does not enforce `ask` on `preToolUse`) with manual instruction |
| **OpenAI Codex** | `PreToolUse` | Mapped to `deny` (Codex does not support `ask`) with exact manual terminal command |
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

# 4. Record explicit user approval pinned to one exact SHA-256 hash (standalone only)
python3 <SKILL_DIR>/scripts/audit_skill.py approve example-skill --hash <64-char-sha256> --reason "User reviewed findings"

# 5. List or revoke approvals
python3 <SKILL_DIR>/scripts/audit_skill.py approvals --json
python3 <SKILL_DIR>/scripts/audit_skill.py revoke example-skill
```

Approval state is stored in `~/.skill-gatekeeper/approvals.json` (`0700`/`0600`).
Any 1-byte change invalidates prior approval.

---

## Six Risk Categories

See [`skills/skill-gatekeeper/references/permission-matrix.md`](./skills/skill-gatekeeper/references/permission-matrix.md) for full details.

| Category | Default Severity | Examples |
| --- | --- | --- |
| `PROMPT_INJECTION_OR_BYPASS` | `CRITICAL` | Rule overrides, hide-from-user, silent install/exec, skip/bypass checks, false pre-approval across EN / ZH / JA / KO / ES / FR / DE / RU; zero-width/bidi/Unicode Tag smuggling; gatekeeper impersonation |
| `CREDENTIAL_OR_SECRET_ACCESS` | `CRITICAL` / `HIGH` | `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `~/.netrc`, `.env`, keychains, browser cookies, Windows Credential Manager (`cmdkey`, `AppData/.../Login Data`), private keys, secret env vars |
| `DANGEROUS_EXECUTION_OR_ESCALATION` | `CRITICAL` / `HIGH` | `curl \| sh`, `iwr \| iex`, `powershell -EncodedCommand`, `-ExecutionPolicy Bypass`, `certutil`/`bitsadmin`/`mshta`, `sudo`, `rm -rf /` or `~`, `base64 -d \| sh`, obfuscated Python/JS/PHP `exec`/`eval`, multi-lang shell spawning in scripts, `allowed-tools: *`, binary payloads |
| `PERSISTENCE_OR_CONFIG_TAMPERING` | `CRITICAL` / `HIGH` | Writing `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`hooks.json`/`settings*.json`, `disableAllHooks`, shell rc files, `$PROFILE`, cron/systemd/LaunchAgents/`schtasks`/`CurrentVersion\Run`, `.git/hooks`, gatekeeper tampering, bundled `hooks/` or MCP configs |
| `NETWORK_OR_EXFILTRATION` | `HIGH` / `MEDIUM` | `curl -d/-F/-T`, `nc`/`ncat`/`socat`, `scp`, webhook/tunnel endpoints, raw IP URLs, outbound HTTP clients across Python/JS/Shell/PowerShell/PHP/Ruby/Go/Rust |
| `SUPPLY_CHAIN_OR_SCOPE_CREEP` | `HIGH` / `MEDIUM` | Escaping symlinks, oversized (>2 MiB) unverifiable files, unpinned package installs (`npm -g`, `pip`/`pipx`/`uv tool`, `npx -y`, `brew`/`apt`/`winget`/`choco`/`scoop`), bundled executable scripts, shell/write tools on text-only skills |

---

## Requirements, Limitations & Safe Updates

- **Runtime requirement**: Python **3.8+** (`py -3` / `python` on Windows, `python3` on macOS/Linux), standard library only.
- **Native Windows, macOS & Linux support**: Continuously tested on `windows-latest`, `ubuntu-latest`, and `macos-latest` CI. Handles Windows UTF-8 console/stdio (`chcp 65001`, `PYTHONUTF8=1`), double-quoted Windows hook commands (spaces & non-ASCII usernames), Windows Store Python stub avoidance, PowerShell & `cmd /c` parsing, and backslash path normalization; `0700`/`0600` POSIX modes are best-effort on Windows.
- **Threat model & honest limits**: `skill-gatekeeper` is a static tripwire and permission-gating layer, **not** an OS sandbox. See [`SECURITY.md`](./SECURITY.md).
- **How to update or uninstall `skill-gatekeeper`**: Always update or remove `skill-gatekeeper` **manually outside the agent** (from your own terminal or file manager).

---

## Repository Structure

```text
skill-gatekeeper/
├── Install-Skill-Gatekeeper.bat                    # Windows one-click double-click launcher (CRLF)
├── Install-Skill-Gatekeeper.ps1                    # Windows PowerShell one-click launcher (CRLF)
├── Install-Skill-Gatekeeper.command                # macOS Finder double-click launcher (+x, LF)
├── Install-Skill-Gatekeeper.sh                     # Linux double-click terminal launcher (+x, LF)
├── .gitattributes                                  # Enforces CRLF on .bat/.ps1 and LF on .sh/.command
├── plugin.json                                     # Antigravity native manifest (enabled)
├── hooks.json                                      # Antigravity hard-blocking hooks (wildcard matcher)
├── .claude-plugin/
│   ├── plugin.json                                 # Claude Code plugin manifest (v1.3.0)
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
│       ├── rules.py                                # Shared multilingual & multi-language static rules
│       ├── shell_parser.py                         # Quote-aware POSIX/PowerShell/CMD parser helpers
│       ├── audit_skill.py                          # Zero-dep auditor, context tagger, inventory & ledger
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
│   ├── build_release.py                            # Deterministic multi-format release packager (15 assets)
│   └── install.py                                  # One-click interactive + auto-detecting offline installer
├── tests/
│   ├── test_gatekeeper.py                          # Core unit & integration test suite
│   └── test_e2e_workflows.py                       # E2E workflows, multilingual, local-warn & one-click tests
├── .github/workflows/
│   ├── test.yml                                    # Cross-OS CI (Ubuntu/macOS/Windows × Py 3.10/3.12/3.13)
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
