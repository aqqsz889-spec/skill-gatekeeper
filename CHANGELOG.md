# Changelog

All notable changes to `skill-gatekeeper` are documented in this file.

## [1.3.0] - 2026-12-25

### One-Click Double-Click Installers & Native Windows Support
- **Double-click launchers for every OS**:
  - Windows: `Install-Skill-Gatekeeper.bat` (UTF-8 console, real Python 3.8+ discovery via `py -3`/`python`/`python3` avoiding Windows Store stub, pause-on-finish) and `Install-Skill-Gatekeeper.ps1`.
  - macOS: `Install-Skill-Gatekeeper.command` (Finder double-clickable with safe error pause).
  - Linux: `Install-Skill-Gatekeeper.sh` (auto-opens desktop terminal emulator when double-clicked from file managers).
- **Interactive one-click wizard (`tools/install.py --interactive`)**: Auto-detects all AI platforms on the machine, defaults to global/user installation (`[1]`) on Enter, supports drag-and-drop project folder installation (`[2]`), dry-run preview (`[3]`), and one-click `audit-installed` security sweep (`[4]`).
- **Native Windows hook & encoding fixes**:
  - Forced UTF-8 stdin/stdout/stderr reconfiguration across `audit_skill.py`, `gatekeeper_hook.py`, `tools/install.py`, and `tools/build_release.py` (fixes Chinese/multilingual GBK/CP1252 terminal issues).
  - Replaced POSIX-only single quotes (`shlex.quote`) with Windows-safe double quotes (`_quote_cmd_arg`) for paths with spaces in generated hook commands and manual terminal instructions.
  - Resolved real Windows Python interpreter (`sys.executable` for user scope, verified `python`/`py -3` for project scope) and patched copied plugin `hooks.json` files on Windows.
- **Dedicated one-click release packages**: Added `skill-gatekeeper-v1.3.0-windows-oneclick.zip`, `skill-gatekeeper-v1.3.0-macos-linux-oneclick.zip`, and `skill-gatekeeper-v1.3.0-macos-linux-oneclick.tar.gz` (15 verified assets total) plus `.gitattributes` line-ending enforcement.
- **Native Windows CI**: Added `windows-latest` (Python 3.10 / 3.12 / 3.13 + live `Install-Skill-Gatekeeper.bat` test) to `.github/workflows/test.yml`.

## [1.2.0] - 2026-12-25

### Security & Multi-Language Coverage
- **Multilingual prompt-injection static detection**: Added `CRITICAL` rules covering Simplified & Traditional Chinese, Japanese, Korean, Spanish, French, German, and Russian override/hide/bypass/pre-approval phrases in addition to English.
- **Windows / PowerShell & multi-programming-language enforcement**:
  - Static rules for PowerShell remote-exec (`iwr`/`irm`/`DownloadString` + `iex`), `-EncodedCommand`, `-ExecutionPolicy Bypass`, Windows LOLBins (`certutil`, `bitsadmin`, `mshta`, `wscript`/`cscript`), Windows persistence (`$PROFILE`, `schtasks`, `Register-ScheduledTask`, `CurrentVersion\Run`), Windows credential access (`cmdkey`, `ConvertFrom-SecureString`, `AppData/.../Login Data`), and multi-language subprocess/obfuscated execution across Python, JS/TS/Node/Deno/Bun, PHP, Ruby, Perl, Go, Rust, Java, and Lua.
  - Hook-level PowerShell/CMD/multi-language support: Windows backslash path normalization before tokenizing, recursive `pwsh`/`powershell -Command` & `cmd /c` evaluation, UTF-16LE base64 decoding for `-EncodedCommand`, PowerShell cmdlet guards (`Set-Content`, `Add-Content`, `Out-File`, `Copy-Item`, `Move-Item`, `Invoke-WebRequest`, `Expand-Archive`, `Remove-Item`, `Set-Location`), and `lua -e` / `Rscript -e` / `awk` inline inspection.
- **Local workspace remind-first (`ask`) guard**: High-risk local file writes, local script executions, indirect path assembly (`".agents" + "/skills"`), and remote/obfuscated local pipelines (`curl | sh`, `base64 -d | bash`, `iwr | iex`, `powershell -EncodedCommand`) now prompt the user first (`ask` / `force_ask`, or `deny` with manual terminal command on hosts without `ask`) so the user decides whether to proceed, while keeping normal local development silent.
- **Documentation context labeling**: Every finding now includes its exact source `context` (`frontmatter`, `code_block`, `prose`, `script`, `active_component`, or `bundle`) plus `context_summary` (`doc_only`) so technical reference skills are fast and transparent to review.

### Architecture, Installer & Verification
- **Modular zero-dependency script split**: Extracted shared rules into `skills/skill-gatekeeper/scripts/rules.py` and quote-aware POSIX/PowerShell/CMD parsing into `skills/skill-gatekeeper/scripts/shell_parser.py` (with full self-protection and archive verification).
- **Auto-detecting offline installer**: Upgraded `tools/install.py` to default to `--target auto` (auto-detecting workspace/user/PATH AI platforms), plus `--detect`, `--target all-detected`, comma-separated multi-target installs, and `universal` fallback.
- **End-to-end lifecycle harness**: Added `tests/test_e2e_workflows.py` simulating multi-skill batch queues, local remind-first flows, multilingual/PowerShell/multi-language blocks, auto-platform detection, and extracted archive hook runs across all 5 hook platforms.

## [1.1.0] - 2026-12-25

### Security & Hardening
- **Platform-accurate `ask` enforcement**: Mapped confirmation-gated actions (`ask`) to `deny` with explicit manual terminal instructions on OpenAI Codex, Gemini CLI (`BeforeTool`), and Cursor (`preToolUse`), where interactive `ask` is unsupported or unenforced. Kept native interactive confirmation on Antigravity (`force_ask`), Claude Code (`ask`), and Cursor (`beforeShellExecution`).
- **Fixed Cursor & Gemini CLI hook schemas**: Switched Cursor output keys to spec-compliant snake_case (`user_message`, `agent_message`), removed `Shell` from Cursor `preToolUse` matcher, and added `hookSpecificOutput.additionalContext` to Gemini CLI `SessionStart`.
- **Closed shell bypass vectors**: Added quote-aware shell segmentation, recursive inspection of `sh`/`bash`/`zsh` `-c` and `eval`, recursive command-substitution inspection (`$(...)` and backticks), shell redirection/heredoc/`tee` blocking into active skill directories, `cd`/`pushd` + `Cwd` tracking (blocking `git pull`/`curl`/`wget`/mutating commands inside active dirs), inline interpreter checks (`python -c/-m`, `node -e`, `perl -e`, `ruby -e`, `php -r`), symlink (`ln`) blocking into active dirs, and generic fallback blocking for unrecognized non-read-only commands touching active dirs.
- **Host-config & ledger tamper protection**: Gated modifications to `.claude/settings*.json`, `.gemini/config/config.json`, `.gemini/settings.json`, `.cursor/hooks.json`, `.codex/hooks.json`, `disableAllHooks`, plugin disable/uninstall CLIs, and writes referencing approval ledger internals.
- **Anti-impersonation self-check**: Identified `skill-gatekeeper` by install location or exact bundle hash rather than name alone, flagging third-party imposters as `CRITICAL`.
- **Consistent bundle-level approvals**: Removed per-file write hash checks in favor of quarantine + bundle scan + `cp -r` workflow.
- **Fail-closed error handling**: Hook errors touching sensitive skill/plugin, host-config, or gatekeeper paths now fail closed (`deny`).
- **Private ledger permissions & size cap**: Enforced `0700`/`0600` on `~/.skill-gatekeeper/approvals.json`, streamed SHA-256 hashing, and flagged files over 2 MiB as `oversized_file`.
- **Fixed `approve` false positives**: Replaced broad regex matching with parsed subcommand detection so scanning paths containing the word `approve` or `revoke` is never falsely gated.

### Added
- `audit_skill.py audit-installed` subcommand (with `--active-only`, `--limit`, `--json`, exit `2` on unapproved `BLOCKED` bundles).
- Automatic `SessionStart` active-skill audit warning (configurable via `SKILL_GATEKEEPER_SESSION_SCAN=0`).
- Recursive plugin discovery (including Claude Code `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/skills/<skill>`) and Claude `enabledPlugins` state resolution.
- `adapters/gemini-settings.json` ready-to-merge Gemini CLI hook config (millisecond timeouts).
- Antigravity `hooks.json` wildcard matcher (`*`) with args-key classification.
- Portable `<SKILL_DIR>` paths across `SKILL.md` and rule adapters, plus absolute `audit_skill.py` paths in hook messages.
- Multi-format release packager (`tools/build_release.py`) and offline cross-platform installer (`tools/install.py`) supporting `.zip`, `.tar.gz`, `.skill`, platform packs, plain-text prompt, and `SHA256SUMS.txt`.
- `SECURITY.md`, `CHANGELOG.md`, and expanded `tests/test_gatekeeper.py`.

## [1.0.0] - 2026-12-25

### Added
- Initial release of universal cross-AI `skill-gatekeeper` with Antigravity & Claude Code plugin manifests, hard-blocking lifecycle hooks, zero-dependency static auditor (`audit_skill.py`), 6 risk categories, SHA-256 hash-pinned approvals, standing rules, and universal system prompt adapter.
