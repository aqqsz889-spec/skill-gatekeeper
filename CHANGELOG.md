# Changelog

All notable changes to `skill-gatekeeper` are documented in this file.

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
