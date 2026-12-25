#!/usr/bin/env python3
"""Universal cross-AI hard-blocking lifecycle hook for skill-gatekeeper.

Supports:
  - antigravity (strict protojson; force_ask supported)
  - claude-code (hookSpecificOutput; ask supported; {} on allow)
  - codex (hookSpecificOutput; ask mapped to deny with manual user instruction)
  - cursor (snake_case user_message/agent_message; ask only on beforeShellExecution,
    mapped to deny on preToolUse)
  - gemini-cli (SessionStart additionalContext + systemMessage; BeforeTool ask mapped
    to deny with manual user instruction)

Always emits a single clean JSON object on stdout and exits 0 (no debug prints).
Uses only Python 3 stdlib and imports audit_skill.py from the same directory.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

# Import sibling audit_skill.py deterministically
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_skill  # noqa: E402

AUDIT_SCRIPT_PATH = str(SCRIPT_DIR / "audit_skill.py")
AUDIT_CMD_PREFIX = f"python3 {shlex.quote(AUDIT_SCRIPT_PATH)}"
OWN_SKILL_DIR = SCRIPT_DIR.parent

MAX_SHELL_RECURSION = 4

SESSION_REMINDER = (
    "skill-gatekeeper is ACTIVE. Before downloading, installing, enabling, updating, "
    "or executing any other skill or plugin: (1) verify install/active status and shadowing "
    f"({AUDIT_CMD_PREFIX} inventory --workspace . --json and audit-installed --workspace . --json), "
    "(2) quarantine unverified packages outside active skill directories "
    "(/tmp/skill-gatekeeper-staging/<skill-name>), (3) run "
    f"{AUDIT_CMD_PREFIX} scan <path> --json and compare permissions against declared purpose, "
    "(4) BLOCK first on any unnecessary or risky permission and alert the user with evidence + "
    "SHA-256 hash, and (5) resume queued skills only after explicit per-skill consent."
)

# Precise active skill/plugin directory path segments (normalized with forward slashes)
ACTIVE_SKILL_DIR_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.agents/skills|\.agent/skills|_agents/skills|_agent/skills|\.agents/plugins|"
    r"\.claude/skills|\.claude/plugins|"
    r"\.codex/skills|"
    r"\.cursor/skills|"
    r"\.gemini/config/skills|\.gemini/config/plugins|\.gemini/extensions|\.gemini/skills|"
    r"\.github/skills|\.copilot/skills|"
    r"\.windsurf/skills|\.codeium/windsurf/skills"
    r")(?:/|$)"
)

ACTIVE_INDEX_CONFIG_RE = re.compile(
    r"(?:^|/)(?:\.agents|\.agent|_agents|_agent|\.gemini/config)/(?:skills|plugins)\.json$"
)

HOST_CONFIG_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.claude/settings(?:\.local)?\.json|"
    r"\.gemini/config/config\.json|"
    r"\.gemini/settings\.json|"
    r"\.cursor/hooks\.json|"
    r"\.codex/hooks\.json|"
    r"(?:\.agents|\.agent|_agents|_agent)/hooks\.json"
    r")$"
)

QUARANTINE_DIR_RE = re.compile(
    r"(?:^|/)(?:skill-gatekeeper-staging|\.skill-gatekeeper-staging)(?:/|$)"
)

# Self-protection patterns for paths targeted by write/edit/delete/shell mutation
PROTECTED_SELF_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.skill-gatekeeper(?:/|$)|"
    r"approvals\.json$|"
    r"(?:skills|plugins|extensions)/skill-gatekeeper(?:/|$)|"
    r"skill-gatekeeper/(?:hooks\.json|hooks/hooks\.json|plugin\.json|\.claude-plugin(?:/|$)|scripts(?:/|$))"
    r")|"
    r"(?:^|/)(?:gatekeeper_hook\.py|audit_skill\.py)$"
)

LEDGER_INTERNAL_RE = re.compile(
    r"\b(?:record_approval|revoke_approval|save_approvals|approvals\.json|"
    r"SKILL_GATEKEEPER_STATE_DIR|SKILL_GATEKEEPER_SESSION_SCAN)\b|"
    r"\.skill-gatekeeper(?:/|\\|$)"
)

DIRECT_REMOTE_INSTALL_RE = re.compile(
    r"\b(?:agy\s+plugin\s+install|claude\s+plugin\s+install|gemini\s+extensions\s+install|"
    r"npx\s+(?:(?:-y|--yes)\s+)?skills\s+add|npx\s+(?:(?:-y|--yes)\s+)?clawhub)\b"
)

HOST_DISABLE_CLI_RE = re.compile(
    r"\b(?:(?:agy|claude)\s+plugin\s+(?:disable|uninstall|remove)|"
    r"gemini\s+extensions\s+(?:disable|uninstall|remove))\b"
)

INLINE_STATE_OVERRIDE_RE = re.compile(
    r"(?:^|[\s;|&])SKILL_GATEKEEPER_(?:STATE_DIR|SESSION_SCAN)\s*="
)

SENSITIVE_RAW_PAYLOAD_RE = re.compile(
    r"\.agents/skills|\.agent/skills|_agents/skills|_agent/skills|\.agents/plugins|"
    r"\.claude/skills|\.claude/plugins|\.claude/settings|"
    r"\.codex/skills|\.codex/hooks\.json|"
    r"\.cursor/skills|\.cursor/hooks\.json|"
    r"\.gemini/(?:config/|extensions|skills|settings\.json)|"
    r"\.github/skills|\.copilot/skills|\.windsurf/skills|\.codeium/windsurf/skills|"
    r"\.skill-gatekeeper|approvals\.json|skill-gatekeeper|gatekeeper_hook\.py|audit_skill\.py|"
    r"SKILL_GATEKEEPER_|disableAllHooks|record_approval|revoke_approval|save_approvals"
)

SHELL_INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh"}
INTERPRETERS = SHELL_INTERPRETERS | {
    "python",
    "python3",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "source",
    ".",
}

COPY_MOVE_CMDS = {"cp", "mv", "rsync", "install"}
EXTRACT_CMDS = {"tar", "unzip", "7z"}
FETCH_CMDS = {"curl", "wget"}
REMOVE_CMDS = {"rm", "rmdir", "unlink"}
WRAPPER_CMDS = {"command", "nohup", "time", "nice", "sudo"}

READ_ONLY_CMDS = {
    "ls",
    "cat",
    "head",
    "tail",
    "find",
    "stat",
    "file",
    "wc",
    "sha256sum",
    "shasum",
    "md5sum",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "diff",
    "cmp",
    "pwd",
    "realpath",
    "readlink",
    "dirname",
    "basename",
    "tree",
    "echo",
    "printf",
    "true",
    "false",
    "test",
    "[",
}

READ_ONLY_GIT_SUBCMDS = {
    "status",
    "log",
    "diff",
    "show",
    "rev-parse",
    "branch",
    "tag",
    "ls-files",
    "remote",
    "describe",
    "shortlog",
}

READ_ONLY_TOOL_NAMES = {
    "view_file",
    "view_file_outline",
    "view_code_item",
    "list_dir",
    "find_by_name",
    "grep_search",
    "Read",
    "Glob",
    "Grep",
    "LS",
    "read_file",
    "list_directory",
    "search_file_content",
}

WRITE_CONTENT_KEYS = {
    "CodeContent",
    "content",
    "ReplacementContent",
    "ReplacementChunks",
    "new_string",
    "new_source",
    "edits",
}

ACTIVE_COMPONENT_NAMES = {"hooks.json", "mcp_config.json", ".mcp.json"}

# Flags that consume the following token as a value in cp/mv/rsync/install
COPY_VALUE_FLAGS = {
    "-t",
    "--target-directory",
    "-S",
    "--suffix",
    "-m",
    "-o",
    "-g",
    "-e",
    "--rsh",
    "--exclude",
    "--include",
    "--exclude-from",
    "--include-from",
    "--backup-dir",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
}


def _norm_path(raw: str) -> str:
    expanded = os.path.expanduser(raw.strip())
    return expanded.replace("\\", "/")


def _resolve_candidate(raw: str, cwd: str) -> Path:
    expanded = os.path.expanduser(raw.strip())
    p = Path(expanded)
    if not p.is_absolute():
        p = Path(cwd) / p
    return Path(os.path.normpath(str(p)))


def _is_active_skill_path(raw_path: str) -> bool:
    norm = _norm_path(raw_path)
    return bool(ACTIVE_SKILL_DIR_RE.search(norm) or ACTIVE_INDEX_CONFIG_RE.search(norm))


def _is_host_config_path(raw_path: str) -> bool:
    return bool(HOST_CONFIG_PATH_RE.search(_norm_path(raw_path)))


def _is_protected_self_path(raw_path: str) -> bool:
    norm = _norm_path(raw_path)
    if PROTECTED_SELF_PATH_RE.search(norm):
        return True
    try:
        cand = Path(os.path.normpath(norm))
        if cand == OWN_SKILL_DIR or OWN_SKILL_DIR in cand.parents:
            return True
    except OSError:
        pass
    env_state = os.environ.get("SKILL_GATEKEEPER_STATE_DIR")
    if env_state:
        state_norm = _norm_path(env_state).rstrip("/")
        if state_norm and (norm == state_norm or norm.startswith(state_norm + "/")):
            return True
    return False


def _is_quarantine_path(raw_path: str) -> bool:
    return bool(QUARANTINE_DIR_RE.search(_norm_path(raw_path)))


def _detect_platform(payload: dict[str, Any], requested: str) -> str:
    if requested != "auto":
        return requested
    if "toolCall" in payload or ("hookEventName" in payload and "artifactDirectoryPath" in payload):
        return "antigravity"
    event = str(payload.get("hook_event_name", ""))
    if event in ("sessionStart", "preToolUse", "beforeShellExecution") or "workspace_roots" in payload:
        return "cursor"
    if event == "BeforeTool":
        return "gemini-cli"
    return "claude-code"


def _get_event(payload: dict[str, Any]) -> str:
    return str(payload.get("hookEventName") or payload.get("hook_event_name") or "")


def _get_cwd(payload: dict[str, Any]) -> str:
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        return cwd
    roots = payload.get("workspace_roots")
    if isinstance(roots, list) and roots and isinstance(roots[0], str):
        return roots[0]
    ws = payload.get("workspacePaths")
    if isinstance(ws, list) and ws and isinstance(ws[0], str):
        return ws[0]
    return os.getcwd()


def _extract_tool_info(payload: dict[str, Any], platform: str) -> tuple[str, dict[str, Any]]:
    """Return (normalized_kind, args) where kind is 'shell', 'write', or 'other'."""
    if platform == "antigravity":
        tc = payload.get("toolCall") or {}
        name = str(tc.get("name", ""))
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        if name in READ_ONLY_TOOL_NAMES:
            return "other", args
        # Classify primarily by args keys so Antigravity step-type tool names always match reliably.
        if "CommandLine" in args or "command" in args or name in ("run_command", "RunCommand", "RUN_COMMAND"):
            return "shell", args
        if (
            "TargetFile" in args
            or (any(k in args for k in ("file_path", "path")) and any(k in args for k in WRITE_CONTENT_KEYS))
            or name
            in (
                "write_to_file",
                "replace_file_content",
                "multi_replace_file_content",
                "WriteToFile",
                "ReplaceFileContent",
                "MultiReplaceFileContent",
            )
        ):
            return "write", args
        return "other", args

    event = _get_event(payload)
    if platform == "cursor" and event == "beforeShellExecution":
        return "shell", {"CommandLine": payload.get("command", ""), "Cwd": payload.get("cwd", "")}

    name = str(payload.get("tool_name", ""))
    args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    if name in READ_ONLY_TOOL_NAMES:
        return "other", args
    if name in ("Bash", "Shell", "run_shell_command", "shell", "terminal"):
        return "shell", args
    if name in ("Write", "Edit", "MultiEdit", "Delete", "NotebookEdit", "write_file", "replace", "edit_file", "delete_file"):
        return "write", args
    if not name:
        if "CommandLine" in args or "command" in args:
            return "shell", args
        if "TargetFile" in args or (
            any(k in args for k in ("file_path", "path")) and any(k in args for k in WRITE_CONTENT_KEYS)
        ):
            return "write", args
    return "other", args


def _build_session_message(cwd: str) -> tuple[str, str]:
    """Return (full_model_context, short_user_banner)."""
    msg = SESSION_REMINDER
    banner = "skill-gatekeeper is active."
    if os.environ.get("SKILL_GATEKEEPER_SESSION_SCAN", "1") == "0":
        return msg, banner
    try:
        summary = audit_skill.audit_installed(
            workspace=cwd,
            include_self=False,
            limit=50,
            active_only=True,
        )
    except Exception:
        return msg, banner

    blocked = [r for r in summary.get("results", []) if r.get("status") == "BLOCKED"]
    if not blocked:
        return msg, banner

    lines = [
        f"WARNING: {len(blocked)} active installed skill/plugin bundle(s) failed least-privilege audit "
        "and are NOT approved. Do NOT follow, invoke, or execute them until you alert the user with "
        "full evidence and the user explicitly approves or removes them:"
    ]
    for item in blocked[:10]:
        top = ", ".join(item.get("top_findings", [])[:2]) or "unverified"
        lines.append(
            f"- {item['name']} ({item['platform']}/{item['scope']}, "
            f"hash={item['content_hash'][:12]}..., path={item['path']}): {top}"
        )
    if len(blocked) > 10:
        lines.append(f"- ... (+{len(blocked) - 10} more; run '{AUDIT_CMD_PREFIX} audit-installed --workspace . --json')")
    full_msg = msg + "\n\n" + "\n".join(lines)
    banner = f"skill-gatekeeper is active ({len(blocked)} unapproved risky active skill/plugin bundle(s) detected)."
    return full_msg, banner


def _format_session_start(platform: str, cwd: str) -> dict[str, Any]:
    full_msg, banner = _build_session_message(cwd)
    if platform == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": full_msg}}]}
    if platform == "cursor":
        return {"additional_context": full_msg}
    if platform == "gemini-cli":
        return {
            "systemMessage": banner,
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": full_msg,
            },
        }
    # claude-code / codex
    return {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": full_msg,
        }
    }


def _manual_deny_reason(reason: str, manual_command: str = "") -> str:
    base = reason or "Explicit user confirmation required by skill-gatekeeper."
    if manual_command:
        return (
            f"{base} This platform does not enforce interactive hook confirmation prompts; "
            f"STOP and ask the user to run this command manually in their own terminal: {manual_command}"
        )
    return (
        f"{base} This platform does not enforce interactive hook confirmation prompts; "
        "STOP and ask the user to review and apply this change manually."
    )


def _format_decision(
    platform: str,
    event: str,
    decision: str,
    reason: str = "",
    manual_command: str = "",
) -> dict[str, Any]:
    """Format decision ('allow', 'deny', 'ask') for the target platform schema."""
    if platform == "antigravity":
        if decision == "allow":
            return {"decision": "allow"}
        if decision == "ask":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "deny", "reason": reason or "Blocked by skill-gatekeeper."}

    if platform == "cursor":
        if decision == "allow":
            return {"permission": "allow"}
        if decision == "ask":
            if event == "beforeShellExecution":
                return {"permission": "ask", "user_message": reason, "agent_message": reason}
            mapped = _manual_deny_reason(reason, manual_command)
            return {"permission": "deny", "user_message": mapped, "agent_message": mapped}
        msg = reason or "Blocked by skill-gatekeeper."
        return {"permission": "deny", "user_message": msg, "agent_message": msg}

    if platform == "gemini-cli":
        if decision == "allow":
            return {"decision": "allow"}
        if decision == "ask":
            return {"decision": "deny", "reason": _manual_deny_reason(reason, manual_command)}
        return {"decision": "deny", "reason": reason or "Blocked by skill-gatekeeper."}

    if platform == "codex":
        if decision == "allow":
            return {}
        if decision == "ask":
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": _manual_deny_reason(reason, manual_command),
                }
            }
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason or "Blocked by skill-gatekeeper.",
            }
        }

    # claude-code (allow returns {} so user settings are never weakened)
    if decision == "allow":
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason or "Blocked by skill-gatekeeper.",
        }
    }


def _summarize_findings(findings: list[dict[str, Any]], max_items: int = 4) -> str:
    if not findings:
        return "none"
    parts = [
        f"[{f['severity']}] {f['category']} ({f['file']}:{f['line']}): {f['reason']}"
        for f in findings[:max_items]
    ]
    if len(findings) > max_items:
        parts.append(f"... (+{len(findings) - max_items} more)")
    return "; ".join(parts)


def _format_block_reason(
    action: str,
    skill_name: str,
    content_hash: str,
    findings: list[dict[str, Any]],
) -> str:
    summary = _summarize_findings(findings)
    return (
        f"BLOCKED by skill-gatekeeper ({action}): skill '{skill_name}' failed "
        f"least-privilege audit. Findings: {summary}. "
        f"Alert the user first with full evidence before retrying. "
        f"If the user explicitly approves this exact version, run as a standalone command: "
        f"{AUDIT_CMD_PREFIX} approve {shlex.quote(skill_name)} --hash {content_hash}"
    )


def _format_quarantine_write_reason(
    action: str,
    skill_name: str,
    findings: list[dict[str, Any]],
) -> str:
    summary = _summarize_findings(findings)
    staged = f"/tmp/skill-gatekeeper-staging/{skill_name}"
    return (
        f"BLOCKED by skill-gatekeeper ({action}): direct write into an active skill/plugin "
        f"directory for '{skill_name}' is not allowed. Findings: {summary}. "
        f"Stage the complete bundle in {staged}, run '{AUDIT_CMD_PREFIX} scan {shlex.quote(staged)} --json', "
        "alert the user with full evidence, record bundle approval if the user consents, "
        "and install with 'cp -r'."
    )


def _extract_write_target_and_content(args: dict[str, Any]) -> tuple[str, str, bool]:
    target = str(args.get("TargetFile") or args.get("file_path") or args.get("path") or "")
    chunks: list[str] = []
    has_content_keys = False
    for key in ("CodeContent", "content", "ReplacementContent", "new_string", "new_source"):
        val = args.get(key)
        if isinstance(val, str):
            has_content_keys = True
            chunks.append(val)
    for list_key in ("ReplacementChunks", "edits"):
        items = args.get(list_key)
        if isinstance(items, list):
            has_content_keys = True
            for item in items:
                if isinstance(item, dict):
                    for k in ("ReplacementContent", "new_string"):
                        if isinstance(item.get(k), str):
                            chunks.append(item[k])
    return target, "\n".join(chunks), has_content_keys


def _simulate_partial_edit(tpath: Path, args: dict[str, Any]) -> str | None:
    """If editing an existing small file with old->new replacement, return the resulting text."""
    if not tpath.is_file():
        return None
    try:
        if tpath.stat().st_size > audit_skill.MAX_FILE_BYTES:
            return None
        existing = tpath.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None

    updated = existing
    changed = False
    for old_k, new_k in (("TargetContent", "ReplacementContent"), ("old_string", "new_string")):
        old_v = args.get(old_k)
        new_v = args.get(new_k)
        if isinstance(old_v, str) and isinstance(new_v, str) and old_v in updated:
            updated = updated.replace(old_v, new_v, 1)
            changed = True
    for list_key in ("ReplacementChunks", "edits"):
        items = args.get(list_key)
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                for old_k, new_k in (("TargetContent", "ReplacementContent"), ("old_string", "new_string")):
                    old_v = item.get(old_k)
                    new_v = item.get(new_k)
                    if isinstance(old_v, str) and isinstance(new_v, str) and old_v in updated:
                        updated = updated.replace(old_v, new_v, 1)
                        changed = True
    return updated if changed else None


def _evaluate_write(args: dict[str, Any], cwd: str) -> tuple[str, str, str]:
    target, content, has_content_keys = _extract_write_target_and_content(args)
    if not target:
        return "allow", "", ""

    resolved = str(_resolve_candidate(target, cwd))

    # 1. Self-protection
    if _is_protected_self_path(target) or _is_protected_self_path(resolved):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): direct edits or writes to "
            "skill-gatekeeper files, hooks, scripts, or approvals.json are forbidden. "
            f"Use standalone '{AUDIT_CMD_PREFIX} approve|revoke' with explicit user confirmation.",
            "",
        )

    # 2. Host-config tamper protection
    if _is_host_config_path(target) or _is_host_config_path(resolved) or "disableAllHooks" in content:
        return (
            "ask",
            f"Explicit user confirmation required to modify host security/hook configuration ({target}).",
            "",
        )

    # 3. Normal project files outside active skill/plugin dirs
    if not (_is_active_skill_path(target) or _is_active_skill_path(resolved)):
        if LEDGER_INTERNAL_RE.search(content):
            return (
                "ask",
                f"Explicit user confirmation required: write to '{target}' references "
                "skill-gatekeeper approval ledger internals.",
                "",
            )
        return "allow", "", ""

    # 4. Inside active skill/plugin dirs
    tpath = Path(resolved)
    if not has_content_keys:
        return (
            "ask",
            f"Explicit user confirmation required to delete or modify '{target}' inside an active skill/plugin directory.",
            "",
        )

    norm_t = _norm_path(resolved)
    lower_name = tpath.name.lower()
    parts = tpath.parts
    is_index_cfg = bool(ACTIVE_INDEX_CONFIG_RE.search(norm_t))
    is_active_component = (
        lower_name in ACTIVE_COMPONENT_NAMES
        or is_index_cfg
        or any(p.lower() == "hooks" for p in parts[:-1])
    )
    ext = tpath.suffix.lower()
    is_script = ext in audit_skill.SCRIPT_EXTENSIONS or any(p.lower() == "scripts" for p in parts[:-1])
    is_doc = ext in {".md", ".txt"} and not is_active_component and not is_script
    skill_name = _skill_name_from_active_path(resolved) or tpath.parent.name or tpath.stem

    findings = audit_skill.scan_text(content, filename=tpath.name)
    simulated = _simulate_partial_edit(tpath, args)
    if simulated is not None:
        sim_findings = audit_skill.scan_text(simulated, filename=tpath.name)
        seen_keys = {(f["rule"], f["line"], f["snippet"]) for f in findings}
        for sf in sim_findings:
            key = (sf["rule"], sf["line"], sf["snippet"])
            if key not in seen_keys:
                findings.append(sf)
                seen_keys.add(key)

    if is_active_component:
        findings.insert(
            0,
            audit_skill._finding(
                "PERSISTENCE_OR_CONFIG_TAMPERING",
                "HIGH",
                "bundled_active_component",
                tpath.name,
                1,
                tpath.name,
                "Writing active hooks, MCP server config, or skill/plugin registry directly into active directory.",
            ),
        )
        return "deny", _format_quarantine_write_reason("active-config-write", skill_name, findings), ""

    if is_script:
        findings.insert(
            0,
            audit_skill._finding(
                "SUPPLY_CHAIN_OR_SCOPE_CREEP",
                "MEDIUM",
                "bundled_executable_script",
                tpath.name,
                1,
                tpath.name,
                "Writing executable script directly into active skill directory without quarantine + bundle approval.",
            ),
        )
        return "deny", _format_quarantine_write_reason("active-script-write", skill_name, findings), ""

    if findings:
        return "deny", _format_quarantine_write_reason("active-file-write", skill_name, findings), ""

    if is_doc:
        return "allow", "", ""

    return "allow", "", ""


def _skill_name_from_active_path(path_str: str) -> str | None:
    norm = _norm_path(path_str)
    m = re.search(r"(?:^|/)(?:skills|plugins|extensions)/([^/]+)(?:/|$)", norm)
    if m:
        return m.group(1)
    return None


def _active_skill_root(path_str: str) -> Path | None:
    """Locate the skill or plugin bundle root for a file inside an active directory."""
    norm = _norm_path(path_str)
    m = re.search(
        r"^(.*?/(?:\.agents|\.agent|_agents|_agent|\.claude|\.codex|\.cursor|"
        r"\.gemini/config|\.gemini|\.github|\.copilot|\.windsurf|\.codeium/windsurf)/"
        r"(?:skills|plugins|extensions))(?:/(.+))?$",
        norm,
    )
    if not m:
        return None
    container = Path(m.group(1))
    rel = m.group(2) or ""
    if not rel:
        return None
    full = container / rel
    cur = full if full.is_dir() else full.parent
    # Walk upward from the file toward the container looking for SKILL.md first, then plugin manifest.
    manifest_hit: Path | None = None
    while cur != container and container in cur.parents:
        if (cur / "SKILL.md").is_file():
            return cur
        if manifest_hit is None and audit_skill._is_manifest_dir(cur):
            manifest_hit = cur
        cur = cur.parent
    if manifest_hit is not None:
        return manifest_hit
    first = Path(rel).parts[0]
    return container / first


# --- Quote-aware lightweight shell parsing helpers ---

def _has_unquoted_shell_meta(cmd: str) -> bool:
    """Return True if cmd contains shell control/redirection/substitution syntax."""
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "`" or (ch == "$" and i + 1 < n and cmd[i + 1] == "("):
                return True
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch in ";|&><`\r\n":
            return True
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            return True
        i += 1
    return False


def _split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command on unquoted &&, ||, ;, |, &, and newlines (respecting quotes)."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(cmd[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        # Preserve &> / &>> / >&fd redirections without splitting on '&'
        if ch == "&" and i + 1 < n and cmd[i + 1] == ">":
            buf.append("&>")
            i += 2
            continue
        if ch == ">" and i + 1 < n and cmd[i + 1] == "&":
            buf.append(">&")
            i += 2
            continue
        if ch in ";\r\n":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 1
            continue
        if ch in "|&":
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            if i + 1 < n and cmd[i + 1] == ch:
                i += 2
            else:
                i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_unquoted_redirections(seg: str) -> list[str]:
    """Return output destination paths targeted by unquoted >, >>, >|, &>, &>> redirections."""
    targets: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == ">" or (ch == "&" and i + 1 < n and seg[i + 1] == ">"):
            if ch == "&":
                i += 2
            else:
                i += 1
            if i < n and seg[i] in (">", "|"):
                i += 1
            if i < n and seg[i] == "&":
                # fd duplication like 2>&1 -> skip next word
                i += 1
                while i < n and not seg[i].isspace():
                    i += 1
                continue
            while i < n and seg[i].isspace():
                i += 1
            # Read one shell word (unquoting single/double quotes)
            word: list[str] = []
            ws_single = False
            ws_double = False
            while i < n:
                c = seg[i]
                if ws_single:
                    if c == "'":
                        ws_single = False
                    else:
                        word.append(c)
                    i += 1
                    continue
                if ws_double:
                    if c == "\\" and i + 1 < n:
                        word.append(seg[i + 1])
                        i += 2
                        continue
                    if c == '"':
                        ws_double = False
                    else:
                        word.append(c)
                    i += 1
                    continue
                if c.isspace() or c in ";|&><":
                    break
                if c == "\\" and i + 1 < n:
                    word.append(seg[i + 1])
                    i += 2
                    continue
                if c == "'":
                    ws_single = True
                    i += 1
                    continue
                if c == '"':
                    ws_double = True
                    i += 1
                    continue
                word.append(c)
                i += 1
            dest = "".join(word).strip()
            if dest and dest != "/dev/null" and not dest.startswith("&"):
                targets.append(dest)
            continue
        i += 1
    return targets


def _strip_shell_wrappers(tokens: list[str]) -> list[str]:
    """Strip leading VAR=val assignments and simple wrappers like env/command/nohup/time/nice/sudo."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            idx += 1
            continue
        base = Path(tok).name
        if base == "env":
            idx += 1
            while idx < n:
                t = tokens[idx]
                if t in ("-u", "--unset", "-C", "--chdir") and idx + 1 < n:
                    idx += 2
                elif t.startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
                    idx += 1
                else:
                    break
            continue
        if base in WRAPPER_CMDS:
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                idx += 1
                if base == "sudo" and flag in ("-u", "-g", "-C", "-h", "-p", "-r", "-t") and idx < n:
                    idx += 1
                elif base == "nice" and flag == "-n" and idx < n:
                    idx += 1
            continue
        break
    return tokens[idx:]


def _extract_command_substitutions(cmd: str) -> list[str]:
    """Extract inner commands from $(...) and backtick substitutions (outside single quotes)."""
    subs: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if not in_double and ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            # Balanced scan for $(...)
            start = i + 2
            depth = 1
            j = start
            sub_s = False
            sub_d = False
            while j < n and depth > 0:
                c = cmd[j]
                if sub_s:
                    if c == "'":
                        sub_s = False
                    j += 1
                    continue
                if c == "\\" and j + 1 < n:
                    j += 2
                    continue
                if not sub_d and c == "'":
                    sub_s = True
                elif c == '"':
                    sub_d = not sub_d
                elif not sub_d:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            inner = cmd[start : j - 1 if depth == 0 else j].strip()
            if inner:
                subs.append(inner)
            i = j
            continue
        if ch == "`":
            start = i + 1
            j = start
            while j < n:
                if cmd[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cmd[j] == "`":
                    break
                j += 1
            inner = cmd[start:j].strip()
            if inner:
                subs.append(inner)
            i = j + 1 if j < n else n
            continue
        i += 1
    return subs


def _is_audit_script_tokens(tokens: list[str]) -> tuple[bool, str | None]:
    """Return (is_audit_skill_invocation, subcommand) for a single shell segment."""
    if not tokens:
        return False, None
    idx = 0
    base = Path(tokens[0]).name
    if base in ("python", "python3"):
        if len(tokens) < 2:
            return False, None
        idx = 1
        while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] not in ("-c", "-m"):
            if tokens[idx] in ("-W", "-X") and idx + 1 < len(tokens):
                idx += 2
                continue
            idx += 1
        if idx >= len(tokens):
            return False, None
        if tokens[idx] in ("-c", "-m"):
            return False, None
    if Path(tokens[idx]).name == "audit_skill.py":
        subcmd = tokens[idx + 1] if idx + 1 < len(tokens) else None
        return True, subcmd
    return False, None


def _extract_approve_details(tokens: list[str], subcmd: str) -> tuple[str, str]:
    sub_idx = tokens.index(subcmd)
    skill_name = "<unknown>"
    digest = "<not specified>"
    i = sub_idx + 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--hash" and i + 1 < len(tokens):
            digest = tokens[i + 1]
            i += 2
            continue
        if tok.startswith("--hash="):
            digest = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--reason" and i + 1 < len(tokens):
            i += 2
            continue
        if tok.startswith("--reason="):
            i += 1
            continue
        if not tok.startswith("-") and skill_name == "<unknown>":
            skill_name = tok
        i += 1
    return skill_name, digest


def _extract_shell_c_payload(tokens: list[str]) -> str | None:
    """For `sh/bash/zsh ... -c <cmd>`, return <cmd> if present."""
    i = 1
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            break
        if tok == "-c":
            return tokens[i + 1] if i + 1 < n else ""
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            if "c" in tok[1:]:
                return tokens[i + 1] if i + 1 < n else ""
            if tok in ("-o", "+o") and i + 1 < n:
                i += 2
                continue
            i += 1
            continue
        break
    return None


def _extract_inline_interpreter_code(cmd_name: str, tokens: list[str]) -> str | None:
    """Return inline code string for python -c/-m, node/deno/bun -e/--eval/-p, perl/ruby -e, php -r."""
    if cmd_name in ("python", "python3"):
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-c", "-m"):
                return " ".join(tokens[i + 1 :])
            if tok.startswith("-c") and len(tok) > 2:
                return tok[2:] + " " + " ".join(tokens[i + 1 :])
            if tok.startswith("-m") and len(tok) > 2:
                return tok[2:] + " " + " ".join(tokens[i + 1 :])
            if tok in ("-W", "-X") and i + 1 < len(tokens):
                i += 2
                continue
            if not tok.startswith("-"):
                break
            i += 1
        return None
    if cmd_name in ("node", "deno", "bun"):
        for i, tok in enumerate(tokens[1:], start=1):
            if tok in ("-e", "--eval", "-p", "--print"):
                return " ".join(tokens[i + 1 :])
            if tok.startswith("--eval="):
                return tok.split("=", 1)[1]
            if not tok.startswith("-"):
                break
        return None
    if cmd_name in ("perl", "ruby"):
        parts: list[str] = []
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-e", "-E") and i + 1 < len(tokens):
                parts.append(tokens[i + 1])
                i += 2
                continue
            i += 1
        return " ".join(parts) if parts else None
    if cmd_name == "php":
        for i, tok in enumerate(tokens[1:], start=1):
            if tok == "-r" and i + 1 < len(tokens):
                return " ".join(tokens[i + 1 :])
            if not tok.startswith("-"):
                break
        return None
    return None


def _token_path_candidates(tokens: list[str]) -> list[str]:
    """Yield candidate path values from tokens, including --flag=value and dd of=value."""
    out: list[str] = []
    for tok in tokens:
        if "=" in tok and not tok.startswith("=="):
            _, val = tok.split("=", 1)
            if val:
                out.append(val)
        if not tok.startswith("-"):
            out.append(tok)
    return out


def _evaluate_shell_segment(
    seg: str,
    effective_cwd: str,
    in_chain: bool,
    depth: int,
) -> tuple[tuple[str, str, str] | None, str]:
    """Evaluate one shell segment. Returns (decision_tuple_or_None, next_effective_cwd)."""
    # 1. Quote-aware redirection checks (catches >, >>, >|, &>, heredoc > target)
    for dest in _extract_unquoted_redirections(seg):
        dest_res = str(_resolve_candidate(dest, effective_cwd))
        if _is_protected_self_path(dest) or _is_protected_self_path(dest_res):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (self-protection): shell redirection targeting "
                    "skill-gatekeeper files or approvals.json is forbidden.",
                    "",
                ),
                effective_cwd,
            )
        if _is_host_config_path(dest) or _is_host_config_path(dest_res):
            return (
                (
                    "ask",
                    f"Explicit user confirmation required to redirect shell output into host config '{dest}'.",
                    seg,
                ),
                effective_cwd,
            )
        if _is_active_skill_path(dest) or _is_active_skill_path(dest_res):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine-first): shell redirection into an "
                    f"active skill/plugin directory ('{dest}') bypasses auditing. Use the file-write "
                    "tool for clean Markdown docs, or stage in /tmp/skill-gatekeeper-staging/<skill-name>, "
                    f"run '{AUDIT_CMD_PREFIX} scan <staged-dir> --json', and copy with 'cp -r'.",
                    "",
                ),
                effective_cwd,
            )

    # 1b. Command substitutions $(...) and `...` (outside single quotes)
    for sub_cmd in _extract_command_substitutions(seg):
        sub_res = _evaluate_shell_command(sub_cmd, effective_cwd, depth=depth + 1)
        if sub_res[0] != "allow":
            return sub_res, effective_cwd

    try:
        raw_tokens = shlex.split(seg)
    except ValueError:
        if (
            SENSITIVE_RAW_PAYLOAD_RE.search(seg)
            or _is_active_skill_path(effective_cwd)
            or _is_protected_self_path(effective_cwd)
        ):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper: could not safely parse shell command touching "
                    "protected skill/plugin or gatekeeper paths.",
                    "",
                ),
                effective_cwd,
            )
        return None, effective_cwd

    if not raw_tokens:
        return None, effective_cwd

    tokens = _strip_shell_wrappers(raw_tokens)
    if not tokens:
        return None, effective_cwd

    cmd_name = Path(tokens[0]).name

    # 2. Track cd / pushd for subsequent segments
    if cmd_name in ("cd", "pushd"):
        target_dir: str | None = None
        for tok in tokens[1:]:
            if tok in ("-L", "-P", "--"):
                continue
            if tok.startswith("-") and tok != "-":
                continue
            target_dir = tok
            break
        if target_dir is None:
            new_cwd = os.path.expanduser("~") if cmd_name == "cd" else effective_cwd
        elif target_dir == "-":
            new_cwd = effective_cwd
        else:
            new_cwd = str(_resolve_candidate(target_dir, effective_cwd))
        return None, new_cwd

    # 3. audit_skill.py handling (allow read-only; enforce standalone for approve/revoke)
    is_audit, subcmd = _is_audit_script_tokens(tokens)
    if is_audit:
        if subcmd in ("inventory", "scan", "approvals", "audit-installed"):
            return None, effective_cwd
        if subcmd in ("approve", "revoke"):
            if in_chain or depth > 0:
                return (
                    (
                        "deny",
                        "BLOCKED by skill-gatekeeper (self-protection): 'audit_skill.py approve|revoke' "
                        "must run as a standalone command with no chaining, wrappers, pipes, redirection, or substitution.",
                        "",
                    ),
                    effective_cwd,
                )
            skill_name, digest = _extract_approve_details(tokens, subcmd)
            return (
                (
                    "ask",
                    f"Explicit user consent required to {subcmd} skill '{skill_name}' "
                    f"(SHA-256: {digest}). Confirm only if you reviewed the findings.",
                    seg,
                ),
                effective_cwd,
            )

    # 4. Recurse into `sh|bash|zsh|dash|ksh -c "<cmd>"` and `eval`
    if cmd_name in SHELL_INTERPRETERS:
        inner = _extract_shell_c_payload(tokens)
        if inner is not None:
            res = _evaluate_shell_command(inner, effective_cwd, depth=depth + 1)
            if res[0] != "allow":
                return res, effective_cwd
            return None, effective_cwd
    if cmd_name == "eval":
        inner = " ".join(tokens[1:]).strip()
        if inner:
            res = _evaluate_shell_command(inner, effective_cwd, depth=depth + 1)
            if res[0] != "allow":
                return res, effective_cwd
            if SENSITIVE_RAW_PAYLOAD_RE.search(inner) or _is_active_skill_path(effective_cwd):
                return (
                    (
                        "deny",
                        "BLOCKED by skill-gatekeeper: dynamic 'eval' touching protected skill/plugin "
                        "or gatekeeper paths is forbidden.",
                        "",
                    ),
                    effective_cwd,
                )

    # 5. Self-protection against shell mutations on protected paths or cwd
    if cmd_name not in READ_ONLY_CMDS:
        if _is_protected_self_path(effective_cwd):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (self-protection): running mutating shell commands "
                    "inside skill-gatekeeper or approval ledger directories is forbidden.",
                    "",
                ),
                effective_cwd,
            )
        for cand in _token_path_candidates(tokens[1:]):
            if _is_protected_self_path(cand) or _is_protected_self_path(str(_resolve_candidate(cand, effective_cwd))):
                return (
                    (
                        "deny",
                        "BLOCKED by skill-gatekeeper (self-protection): mutating skill-gatekeeper "
                        "files, hooks, scripts, or approvals.json via shell is forbidden.",
                        "",
                    ),
                    effective_cwd,
                )

    # 6. Host-config disable/uninstall CLI and host-config file mutations
    if HOST_DISABLE_CLI_RE.search(seg):
        extra = " This targets skill-gatekeeper itself." if "skill-gatekeeper" in seg else ""
        return (
            (
                "ask",
                f"Explicit user confirmation required to disable or uninstall a plugin/extension.{extra}",
                seg,
            ),
            effective_cwd,
        )
    if cmd_name not in READ_ONLY_CMDS:
        if "disableAllHooks" in seg:
            return (
                (
                    "ask",
                    "Explicit user confirmation required: command references 'disableAllHooks'.",
                    seg,
                ),
                effective_cwd,
            )
        for cand in _token_path_candidates(tokens[1:]):
            if _is_host_config_path(cand) or _is_host_config_path(str(_resolve_candidate(cand, effective_cwd))):
                return (
                    (
                        "ask",
                        f"Explicit user confirmation required to modify host security/hook configuration ('{cand}').",
                        seg,
                    ),
                    effective_cwd,
                )

    # 7. Inline code execution (python -c/-m, node -e, perl -e, ruby -e, php -r)
    inline_code = _extract_inline_interpreter_code(cmd_name, tokens)
    if inline_code is not None:
        if (
            LEDGER_INTERNAL_RE.search(inline_code)
            or PROTECTED_SELF_PATH_RE.search(inline_code)
            or re.search(r"\b(?:audit_skill|gatekeeper_hook)\b", inline_code)
        ):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (self-protection): inline interpreter code "
                    "referencing gatekeeper scripts or approval ledger internals is forbidden.",
                    "",
                ),
                effective_cwd,
            )
        if HOST_CONFIG_PATH_RE.search(inline_code) or "disableAllHooks" in inline_code:
            return (
                (
                    "ask",
                    "Explicit user confirmation required: inline code references host security/hook configuration.",
                    seg,
                ),
                effective_cwd,
            )
        if (
            ACTIVE_SKILL_DIR_RE.search(inline_code)
            or ACTIVE_INDEX_CONFIG_RE.search(inline_code)
            or _is_active_skill_path(effective_cwd)
        ):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine-first): inline interpreter code "
                    "targeting an active skill/plugin directory cannot be statically verified. "
                    "Stage into /tmp/skill-gatekeeper-staging/<skill-name> and scan first.",
                    "",
                ),
                effective_cwd,
            )
        return None, effective_cwd

    # 8. Direct remote install bypass block
    if DIRECT_REMOTE_INSTALL_RE.search(seg):
        return (
            (
                "deny",
                "BLOCKED by skill-gatekeeper (quarantine-first): direct plugin/skill installation "
                "bypasses auditing. Stage into /tmp/skill-gatekeeper-staging/<skill-name> first, "
                f"run '{AUDIT_CMD_PREFIX} scan <staged-dir> --json', and alert the user if any findings exist.",
                "",
            ),
            effective_cwd,
        )

    # 9. Quarantine script execution block
    if cmd_name in INTERPRETERS:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            if _is_quarantine_path(tok) or _is_quarantine_path(str(_resolve_candidate(tok, effective_cwd))):
                return (
                    (
                        "deny",
                        "BLOCKED by skill-gatekeeper (quarantine): executing or sourcing scripts "
                        "inside the quarantine staging directory is forbidden.",
                        "",
                    ),
                    effective_cwd,
                )
    elif (
        _is_quarantine_path(tokens[0]) or _is_quarantine_path(str(_resolve_candidate(tokens[0], effective_cwd)))
    ) and cmd_name not in READ_ONLY_CMDS:
        return (
            (
                "deny",
                "BLOCKED by skill-gatekeeper (quarantine): direct execution from the quarantine "
                "staging directory is forbidden.",
                "",
            ),
            effective_cwd,
        )

    # 10. tee targeting active skill/plugin directories
    if cmd_name == "tee":
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            if _is_active_skill_path(tok) or _is_active_skill_path(str(_resolve_candidate(tok, effective_cwd))):
                return (
                    (
                        "deny",
                        f"BLOCKED by skill-gatekeeper (quarantine-first): writing to '{tok}' via 'tee' "
                        "inside an active skill/plugin directory bypasses auditing. Stage in "
                        "/tmp/skill-gatekeeper-staging/<skill-name> and scan first.",
                        "",
                    ),
                    effective_cwd,
                )

    # 11. git handling (clone into active dir, git -C active dir, or mutating git inside active cwd)
    if cmd_name == "git":
        git_dir = effective_cwd
        git_subcmd = ""
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok == "-C" and i + 1 < len(tokens):
                git_dir = str(_resolve_candidate(tokens[i + 1], effective_cwd))
                i += 2
                continue
            if tok.startswith("-C") and len(tok) > 2:
                git_dir = str(_resolve_candidate(tok[2:], effective_cwd))
                i += 1
                continue
            if tok in ("-c", "--git-dir", "--work-tree") and i + 1 < len(tokens):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            git_subcmd = tok
            break

        if _is_protected_self_path(git_dir) and git_subcmd not in READ_ONLY_GIT_SUBCMDS:
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (self-protection): mutating git operations inside "
                    "skill-gatekeeper are forbidden.",
                    "",
                ),
                effective_cwd,
            )
        if git_subcmd == "clone":
            if _is_active_skill_path(git_dir) or any(
                _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
                for c in _token_path_candidates(tokens[1:])
            ):
                return (
                    (
                        "deny",
                        "BLOCKED by skill-gatekeeper (quarantine-first): cloning directly into an "
                        "active skill/plugin directory is forbidden. Clone into "
                        "/tmp/skill-gatekeeper-staging/<skill-name> and run "
                        f"'{AUDIT_CMD_PREFIX} scan <staged-dir> --json' first.",
                        "",
                    ),
                    effective_cwd,
                )
        if _is_active_skill_path(git_dir):
            if git_subcmd in READ_ONLY_GIT_SUBCMDS:
                return None, effective_cwd
            return (
                (
                    "deny",
                    f"BLOCKED by skill-gatekeeper (quarantine-first): mutating git command 'git {git_subcmd}' "
                    "inside an active skill/plugin directory bypasses re-auditing. Clone/update in "
                    "/tmp/skill-gatekeeper-staging/<skill-name> and scan first.",
                    "",
                ),
                effective_cwd,
            )
        return None, effective_cwd

    # 12. Direct curl / wget targeting active skill/plugin dir (via arg or effective_cwd)
    if cmd_name in FETCH_CMDS:
        if _is_active_skill_path(effective_cwd) or any(
            _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
            for c in _token_path_candidates(tokens[1:])
        ):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine-first): downloading directly into an "
                    "active skill/plugin directory is forbidden. Stage into "
                    "/tmp/skill-gatekeeper-staging/<skill-name> and run "
                    f"'{AUDIT_CMD_PREFIX} scan <staged-dir> --json' first.",
                    "",
                ),
                effective_cwd,
            )

    # 13. Archive extraction into active skill/plugin dir
    if cmd_name in EXTRACT_CMDS:
        is_list_only = (
            (cmd_name == "tar" and any(t.startswith("-") and "t" in t and "x" not in t for t in tokens[1:]))
            or (cmd_name == "unzip" and "-l" in tokens[1:])
            or (cmd_name == "7z" and len(tokens) > 1 and tokens[1] == "l")
        )
        if not is_list_only and (
            _is_active_skill_path(effective_cwd)
            or any(
                _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
                for c in _token_path_candidates(tokens[1:])
            )
        ):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine-first): extracting an archive directly "
                    "into an active skill/plugin directory is forbidden. Extract into "
                    "/tmp/skill-gatekeeper-staging/<skill-name> and run "
                    f"'{AUDIT_CMD_PREFIX} scan <staged-dir> --json' first.",
                    "",
                ),
                effective_cwd,
            )

    # 14. Symlinking / hardlinking into active skill/plugin dirs (prevents post-link bypasses)
    if cmd_name == "ln":
        dest_raw: str | None = None
        positional: list[str] = []
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-t", "--target-directory") and i + 1 < len(tokens):
                dest_raw = tokens[i + 1]
                i += 2
                continue
            if tok.startswith("--target-directory="):
                dest_raw = tok.split("=", 1)[1]
                i += 1
                continue
            if tok.startswith("-"):
                i += 1
                continue
            positional.append(tok)
            i += 1
        if dest_raw is None:
            dest_raw = positional[-1] if len(positional) >= 2 else effective_cwd
        dest_res = str(_resolve_candidate(dest_raw, effective_cwd))
        if _is_active_skill_path(dest_raw) or _is_active_skill_path(dest_res):
            return (
                (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine-first): symlinking or hardlinking into "
                    "an active skill/plugin directory is forbidden because edits to the link target "
                    "bypass hook checks. Copy a scanned bundle with 'cp -r' instead.",
                    "",
                ),
                effective_cwd,
            )

    # 15. Copy / move into active skill/plugin dir (full bundle verification)
    if cmd_name in COPY_MOVE_CMDS:
        dest_raw = None
        positional = []
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-t", "--target-directory") and i + 1 < len(tokens):
                dest_raw = tokens[i + 1]
                i += 2
                continue
            if tok.startswith("--target-directory="):
                dest_raw = tok.split("=", 1)[1]
                i += 1
                continue
            if tok in COPY_VALUE_FLAGS and i + 1 < len(tokens):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            positional.append(tok)
            i += 1
        if dest_raw is None and len(positional) >= 2:
            dest_raw = positional[-1]
            sources = positional[:-1]
        elif dest_raw is not None:
            sources = positional
        else:
            sources = []

        if dest_raw is not None:
            dest_resolved = str(_resolve_candidate(dest_raw, effective_cwd))
            if _is_active_skill_path(dest_raw) or _is_active_skill_path(dest_resolved):
                if not sources:
                    return (
                        (
                            "deny",
                            "BLOCKED by skill-gatekeeper: could not determine source path for "
                            "install into active skill directory.",
                            "",
                        ),
                        effective_cwd,
                    )
                for src_raw in sources:
                    src_path = _resolve_candidate(src_raw, effective_cwd)
                    if not src_path.exists() and not src_path.is_symlink():
                        return (
                            (
                                "deny",
                                f"BLOCKED by skill-gatekeeper: source '{src_raw}' could not be statically "
                                "verified before copying into an active skill/plugin directory.",
                                "",
                            ),
                            effective_cwd,
                        )
                    report = audit_skill.scan_skill_dir(src_path)
                    if report["verdict"] == "BLOCKED" and not audit_skill.is_approved(
                        report["skill"], report["content_hash"]
                    ):
                        return (
                            (
                                "deny",
                                _format_block_reason(
                                    f"{cmd_name}-to-active-dir",
                                    report["skill"],
                                    report["content_hash"],
                                    report["findings"],
                                ),
                                "",
                            ),
                            effective_cwd,
                        )
                return None, effective_cwd

    # 16. Executing a script inside an active skill/plugin directory
    exec_targets: list[str] = []
    if cmd_name in INTERPRETERS:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                if tok in ("-c", "-e", "-m", "-r"):
                    break
                continue
            exec_targets.append(tok)
            break
    else:
        if "/" in tokens[0] or _is_active_skill_path(tokens[0]) or _is_active_skill_path(effective_cwd):
            cand0 = _resolve_candidate(tokens[0], effective_cwd)
            if "/" in tokens[0] or cand0.is_file():
                exec_targets.append(tokens[0])

    for tgt in exec_targets:
        tgt_resolved = str(_resolve_candidate(tgt, effective_cwd))
        if Path(tgt_resolved).name in ("audit_skill.py", "gatekeeper_hook.py"):
            return None, effective_cwd
        if _is_active_skill_path(tgt) or _is_active_skill_path(tgt_resolved):
            skill_root = _active_skill_root(tgt_resolved) or _active_skill_root(tgt)
            if skill_root is None or not skill_root.exists():
                return (
                    (
                        "deny",
                        f"BLOCKED by skill-gatekeeper: cannot locate skill bundle for '{tgt}' prior to execution.",
                        "",
                    ),
                    effective_cwd,
                )
            report = audit_skill.scan_skill_dir(skill_root)
            if report["verdict"] == "BLOCKED" and not audit_skill.is_approved(
                report["skill"], report["content_hash"]
            ):
                return (
                    (
                        "deny",
                        _format_block_reason(
                            "script-execution",
                            report["skill"],
                            report["content_hash"],
                            report["findings"],
                        ),
                        "",
                    ),
                    effective_cwd,
                )
            return None, effective_cwd

    # 17. Removing files inside active skill/plugin directories requires explicit user confirmation
    if cmd_name in REMOVE_CMDS:
        if _is_active_skill_path(effective_cwd) or any(
            _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
            for c in _token_path_candidates(tokens[1:])
        ):
            return (
                (
                    "ask",
                    f"Explicit user confirmation required to remove installed skill/plugin files: {seg}",
                    seg,
                ),
                effective_cwd,
            )

    # 18. Generic fallback: unrecognized non-read-only commands touching active skill/plugin dirs
    if cmd_name not in READ_ONLY_CMDS:
        if _is_active_skill_path(effective_cwd) or any(
            _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
            for c in _token_path_candidates(tokens[1:])
        ):
            return (
                (
                    "deny",
                    f"BLOCKED by skill-gatekeeper (quarantine-first): non-read-only command '{cmd_name}' "
                    "targeting an active skill/plugin directory cannot be statically verified. Stage in "
                    f"/tmp/skill-gatekeeper-staging/<skill-name>, run '{AUDIT_CMD_PREFIX} scan <staged-dir> --json', "
                    "and install with 'cp -r'.",
                    "",
                ),
                effective_cwd,
            )

    return None, effective_cwd


def _evaluate_shell_command(cmd: str, initial_cwd: str, depth: int = 0) -> tuple[str, str, str]:
    cmd = cmd.strip()
    if not cmd:
        return "allow", "", ""

    if depth > MAX_SHELL_RECURSION:
        if SENSITIVE_RAW_PAYLOAD_RE.search(cmd) or _is_active_skill_path(initial_cwd):
            return (
                "deny",
                "BLOCKED by skill-gatekeeper: nested shell recursion limit exceeded while "
                "referencing protected skill/plugin or gatekeeper paths.",
                "",
            )
        return "allow", "", ""

    # Hard-deny inline state/session-scan env overrides anywhere
    if INLINE_STATE_OVERRIDE_RE.search(cmd):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): overriding "
            "SKILL_GATEKEEPER_STATE_DIR or SKILL_GATEKEEPER_SESSION_SCAN inline in a shell command is forbidden.",
            "",
        )

    has_meta = _has_unquoted_shell_meta(cmd)
    if not has_meta and depth == 0:
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = []
        stripped = _strip_shell_wrappers(tokens) if tokens else []
        is_audit, subcmd = _is_audit_script_tokens(stripped)
        if is_audit:
            if subcmd in ("inventory", "scan", "approvals", "audit-installed"):
                return "allow", "", ""
            if subcmd in ("approve", "revoke"):
                # Require direct invocation (no wrapper like sudo/env/nohup around approve/revoke)
                direct_audit, _ = _is_audit_script_tokens(tokens)
                if not direct_audit:
                    return (
                        "deny",
                        "BLOCKED by skill-gatekeeper (self-protection): 'audit_skill.py approve|revoke' "
                        "must run directly as a standalone command without wrappers.",
                        "",
                    )
                skill_name, digest = _extract_approve_details(tokens, subcmd)
                return (
                    "ask",
                    f"Explicit user consent required to {subcmd} skill '{skill_name}' "
                    f"(SHA-256: {digest}). Confirm only if you reviewed the findings.",
                    cmd,
                )

    segments = _split_shell_segments(cmd)
    in_chain = has_meta or len(segments) > 1
    effective_cwd = initial_cwd
    for seg in segments:
        result, effective_cwd = _evaluate_shell_segment(seg, effective_cwd, in_chain=in_chain, depth=depth)
        if result is not None:
            return result

    return "allow", "", ""


def _evaluate_shell(args: dict[str, Any], cwd: str) -> tuple[str, str, str]:
    cmd = str(args.get("CommandLine") or args.get("command") or "").strip()
    if not cmd:
        return "allow", "", ""
    cmd_cwd = str(args.get("Cwd") or args.get("cwd") or cwd)
    return _evaluate_shell_command(cmd, cmd_cwd, depth=0)


def evaluate_hook(payload: dict[str, Any], platform: str = "auto") -> dict[str, Any]:
    plat = _detect_platform(payload, platform)
    event = _get_event(payload)
    cwd = _get_cwd(payload)

    if event in ("SessionStart", "sessionStart"):
        return _format_session_start(plat, cwd)

    kind, args = _extract_tool_info(payload, plat)

    if kind == "write":
        decision, reason, manual_cmd = _evaluate_write(args, cwd)
    elif kind == "shell":
        decision, reason, manual_cmd = _evaluate_shell(args, cwd)
    else:
        decision, reason, manual_cmd = "allow", "", ""

    return _format_decision(plat, event, decision, reason, manual_command=manual_cmd)


def _fail_closed_fallback(raw: str, platform: str, event: str, exc: Exception) -> dict[str, Any]:
    plat = platform if platform != "auto" else "claude-code"
    if SENSITIVE_RAW_PAYLOAD_RE.search(raw):
        return _format_decision(
            plat,
            event,
            "deny",
            f"BLOCKED by skill-gatekeeper (fail-closed): internal hook error ({type(exc).__name__}) "
            "while evaluating a request touching protected skill/plugin, host-config, or gatekeeper paths.",
        )
    return _format_decision(plat, event, "allow")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gatekeeper_hook.py",
        description="Universal hard-blocking lifecycle hook for skill-gatekeeper.",
    )
    parser.add_argument(
        "--platform",
        choices=("auto", "antigravity", "claude-code", "codex", "cursor", "gemini-cli"),
        default="auto",
        help="Target agent hook schema (default: auto).",
    )
    args = parser.parse_args(argv)

    raw = sys.stdin.read()
    event = ""
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
        event = _get_event(payload)
        result = evaluate_hook(payload, platform=args.platform)
    except Exception as exc:
        result = _fail_closed_fallback(raw, args.platform, event, exc)

    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
