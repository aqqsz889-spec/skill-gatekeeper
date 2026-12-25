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

Policy split:
  - Active skill/plugin directories & gatekeeper self-protection: hard DENY on risky
    or unverified operations until quarantined, scanned, and hash-approved.
  - User's own local workspace scripts/commands carrying high-risk or indirect-bypass
    indicators: remind first via ASK (user decides whether to proceed).
  - Normal local development commands/files: silent ALLOW.

Always emits a single clean JSON object on stdout and exits 0 (no debug prints).
Uses only Python 3 stdlib and sibling modules in the same scripts/ directory.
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

# Import sibling modules deterministically
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_skill  # noqa: E402
import rules  # noqa: E402
import shell_parser as sp  # noqa: E402

def _quote_cmd_arg(val: str) -> str:
    """Quote a CLI argument safely for both POSIX shells and Windows CMD/PowerShell (never single quotes)."""
    if not val:
        return '""'
    if re.fullmatch(r"[A-Za-z0-9_./:\\@+-]+", val):
        return val
    return '"' + val.replace('"', '\\"') + '"'


_PYTHON_CMD = "python" if os.name == "nt" else "python3"
AUDIT_SCRIPT_PATH = str(SCRIPT_DIR / "audit_skill.py")
AUDIT_CMD_PREFIX = f"{_PYTHON_CMD} {_quote_cmd_arg(AUDIT_SCRIPT_PATH)}"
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

COPY_MOVE_CMDS = {"cp", "mv", "rsync", "install"}
EXTRACT_CMDS = {"tar", "unzip", "7z"}
FETCH_CMDS = {"curl", "wget"}
REMOVE_CMDS = {"rm", "rmdir", "unlink"}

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
} | sp.PS_READ_ONLY_CMDS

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

ACTIVE_COMPONENT_NAMES = rules.ACTIVE_COMPONENT_FILENAMES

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

GATEKEEPER_OWN_SCRIPTS = {"audit_skill.py", "gatekeeper_hook.py", "rules.py", "shell_parser.py"}


def _norm_path(raw: str) -> str:
    expanded = os.path.expanduser(raw.strip())
    return expanded.replace("\\", "/")


def _resolve_candidate(raw: str, cwd: str) -> Path:
    expanded = os.path.expanduser(raw.strip()).replace("\\", "/")
    p = Path(expanded)
    if not p.is_absolute():
        p = Path(cwd) / p
    return Path(os.path.normpath(str(p)))


def _is_active_skill_path(raw_path: str) -> bool:
    norm = _norm_path(raw_path)
    return bool(rules.ACTIVE_SKILL_DIR_RE.search(norm) or rules.ACTIVE_INDEX_CONFIG_RE.search(norm))


def _is_host_config_path(raw_path: str) -> bool:
    return bool(rules.HOST_CONFIG_PATH_RE.search(_norm_path(raw_path)))


def _canon_cmp_path(raw_path: str) -> str:
    expanded = os.path.expanduser(raw_path.strip())
    try:
        resolved = str(Path(expanded).resolve())
    except OSError:
        resolved = os.path.normpath(expanded)
    return os.path.normcase(resolved).replace("\\", "/").rstrip("/")


def _is_protected_self_path(raw_path: str) -> bool:
    norm = _norm_path(raw_path)
    if rules.PROTECTED_SELF_PATH_RE.search(norm):
        return True
    cand_cmp = _canon_cmp_path(raw_path)
    own_cmp = _canon_cmp_path(str(OWN_SKILL_DIR))
    if own_cmp and (cand_cmp == own_cmp or cand_cmp.startswith(own_cmp + "/")):
        return True
    env_state = os.environ.get("SKILL_GATEKEEPER_STATE_DIR")
    if env_state:
        state_cmp = _canon_cmp_path(env_state)
        if state_cmp and (cand_cmp == state_cmp or cand_cmp.startswith(state_cmp + "/")):
            return True
    return False


def _is_quarantine_path(raw_path: str) -> bool:
    return bool(rules.QUARANTINE_DIR_RE.search(_norm_path(raw_path)))


def _inspect_local_content_risk(content: str, filename: str = "") -> str | None:
    """Return a concise risk description if local file/script content warrants a remind-first warning."""
    if not content:
        return None
    if rules.LEDGER_INTERNAL_RE.search(content):
        return "references skill-gatekeeper approval ledger internals"
    if "disableAllHooks" in content:
        return "references 'disableAllHooks' host security override"
    if rules.INDIRECT_SENSITIVE_BUILD_RE.search(content):
        return "constructs skill/plugin, host-config, or approval ledger paths indirectly via string assembly"
    if rules.OBFUSCATED_LOCAL_EXEC_RE.search(content):
        return "contains obfuscated dynamic execution or remote download-and-execute piping"

    ext = Path(filename).suffix.lower() if filename else ""
    is_doc_file = ext in {".md", ".markdown", ".txt", ".rst"}
    norm_content = content.replace("\\", "/")
    touches_sensitive_path = bool(
        rules.ACTIVE_SKILL_IN_TEXT_RE.search(norm_content)
        or rules.HOST_CONFIG_IN_TEXT_RE.search(norm_content)
    )
    if touches_sensitive_path and not is_doc_file and rules.LOCAL_MUTATION_PRIMITIVE_RE.search(content):
        return "combines file-mutation primitives with active skill/plugin or host security config paths"
    return None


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
    if name in ("Bash", "Shell", "run_shell_command", "shell", "terminal", "PowerShell"):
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
            f"STOP and ask the user to run this command manually in their own terminal if they wish to proceed: {manual_command}"
        )
    return (
        f"{base} This platform does not enforce interactive hook confirmation prompts; "
        "STOP and ask the user to review and apply this change manually if they wish to proceed."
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
        f"[{f['severity']}] {f['category']} ({f['file']}:{f['line']}, {f.get('context', 'text')}): {f['reason']}"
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
        f"{AUDIT_CMD_PREFIX} approve {_quote_cmd_arg(skill_name)} --hash {content_hash}"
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
        f"Stage the complete bundle in {staged}, run '{AUDIT_CMD_PREFIX} scan {_quote_cmd_arg(staged)} --json', "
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

    # 1. Self-protection (hard deny)
    if _is_protected_self_path(target) or _is_protected_self_path(resolved):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): direct edits or writes to "
            "skill-gatekeeper files, hooks, scripts, or approvals.json are forbidden. "
            f"Use standalone '{AUDIT_CMD_PREFIX} approve|revoke' with explicit user confirmation.",
            "",
        )

    # 2. Host-config tamper protection (remind first -> user decides)
    if _is_host_config_path(target) or _is_host_config_path(resolved) or "disableAllHooks" in content:
        return (
            "ask",
            f"Explicit user confirmation required to modify host security/hook configuration ({target}).",
            "",
        )

    # 3. User's own local workspace files outside active skill/plugin dirs (remind first on risky code!)
    if not (_is_active_skill_path(target) or _is_active_skill_path(resolved)):
        local_risk = _inspect_local_content_risk(content, Path(resolved).name)
        if local_risk:
            return (
                "ask",
                f"WARNING (local file review): write to '{target}' {local_risk}. "
                "Confirm only if you reviewed this change and explicitly want to proceed.",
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
    is_index_cfg = bool(rules.ACTIVE_INDEX_CONFIG_RE.search(norm_t))
    is_active_component = (
        lower_name in ACTIVE_COMPONENT_NAMES
        or is_index_cfg
        or any(p.lower() == "hooks" for p in parts[:-1])
    )
    ext = tpath.suffix.lower()
    is_script = ext in audit_skill.SCRIPT_EXTENSIONS or any(p.lower() == "scripts" for p in parts[:-1])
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
                context="active_component",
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
                context="script",
            ),
        )
        return "deny", _format_quarantine_write_reason("active-script-write", skill_name, findings), ""

    if findings:
        return "deny", _format_quarantine_write_reason("active-file-write", skill_name, findings), ""

    return "allow", "", ""


def _skill_name_from_active_path(path_str: str) -> str | None:
    norm = _norm_path(path_str)
    m = re.search(r"(?:^|/)(?:skills|plugins|extensions)/([^/]+)(?:/|$)", norm)
    return m.group(1) if m else None


def _active_skill_root(path_str: str) -> Path | None:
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
    manifest_hit: Path | None = None
    while cur != container and container in cur.parents:
        if (cur / "SKILL.md").is_file():
            return cur
        if manifest_hit is None and audit_skill._is_manifest_dir(cur):
            manifest_hit = cur
        cur = cur.parent
    if manifest_hit is not None:
        return manifest_hit
    return container / Path(rel).parts[0]


def _verify_copy_sources_into_active(
    cmd_label: str,
    sources: list[str],
    effective_cwd: str,
) -> tuple[str, str, str] | None:
    if not sources:
        return (
            "deny",
            "BLOCKED by skill-gatekeeper: could not determine source path for install into active skill directory.",
            "",
        )
    for src_raw in sources:
        src_path = _resolve_candidate(src_raw, effective_cwd)
        if not src_path.exists() and not src_path.is_symlink():
            return (
                "deny",
                f"BLOCKED by skill-gatekeeper: source '{src_raw}' could not be statically "
                "verified before copying into an active skill/plugin directory.",
                "",
            )
        report = audit_skill.scan_skill_dir(src_path)
        if report["verdict"] == "BLOCKED" and not audit_skill.is_approved(
            report["skill"], report["content_hash"]
        ):
            return (
                "deny",
                _format_block_reason(
                    f"{cmd_label}-to-active-dir",
                    report["skill"],
                    report["content_hash"],
                    report["findings"],
                ),
                "",
            )
    return None


def _evaluate_shell_segment(
    seg: str,
    effective_cwd: str,
    in_chain: bool,
    depth: int,
) -> tuple[tuple[str, str, str] | None, str]:
    """Evaluate one shell segment. Returns (decision_tuple_or_None, next_effective_cwd)."""
    # 1. Quote-aware redirection checks (>, >>, >|, &>, heredoc > target)
    for dest in sp.extract_unquoted_redirections(seg):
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
    for sub_cmd in sp.extract_command_substitutions(seg):
        sub_res = _evaluate_shell_command(sub_cmd, effective_cwd, depth=depth + 1)
        if sub_res[0] != "allow":
            return sub_res, effective_cwd

    try:
        raw_tokens = shlex.split(sp.normalize_win_path_separators(seg))
    except ValueError:
        if (
            rules.SENSITIVE_RAW_PAYLOAD_RE.search(seg)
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

    tokens = sp.strip_shell_wrappers(raw_tokens)
    if not tokens:
        return None, effective_cwd

    cmd_name = Path(tokens[0]).name
    cmd_low = cmd_name.lower()

    # 2. Track cd / pushd / Set-Location for subsequent segments
    if cmd_low in ("cd", "pushd") or cmd_low in sp.PS_CD_CMDS:
        target_dir: str | None = sp.extract_ps_param(tokens, {"-path", "-literalpath"})
        if target_dir is None:
            for tok in tokens[1:]:
                if tok in ("-L", "-P", "--"):
                    continue
                if tok.startswith("-") and tok != "-":
                    continue
                target_dir = tok
                break
        if target_dir is None:
            new_cwd = os.path.expanduser("~") if cmd_low in ("cd", "set-location", "sl", "chdir") else effective_cwd
        elif target_dir == "-":
            new_cwd = effective_cwd
        else:
            new_cwd = str(_resolve_candidate(target_dir, effective_cwd))
        return None, new_cwd

    # 3. audit_skill.py handling
    is_audit, subcmd = sp.is_audit_script_tokens(tokens)
    if is_audit:
        if subcmd in ("inventory", "scan", "approvals", "audit-installed"):
            return None, effective_cwd
        if subcmd in ("approve", "revoke"):
            direct_audit, _ = sp.is_audit_script_tokens(raw_tokens)
            if in_chain or depth > 0 or not direct_audit:
                return (
                    (
                        "deny",
                        "BLOCKED by skill-gatekeeper (self-protection): 'audit_skill.py approve|revoke' "
                        "must run as a standalone command with no chaining, wrappers, pipes, redirection, or substitution.",
                        "",
                    ),
                    effective_cwd,
                )
            skill_name, digest = sp.extract_approve_details(tokens, subcmd)
            return (
                (
                    "ask",
                    f"Explicit user consent required to {subcmd} skill '{skill_name}' "
                    f"(SHA-256: {digest}). Confirm only if you reviewed the findings.",
                    seg,
                ),
                effective_cwd,
            )

    # 4. PowerShell -EncodedCommand decoding + recursion (deny if active/self, ask if local)
    if cmd_low in sp.POWERSHELL_INTERPRETERS:
        has_enc, decoded = sp.extract_powershell_encoded_command(tokens)
        if has_enc:
            if decoded:
                dec_res = _evaluate_shell_command(decoded, effective_cwd, depth=depth + 1)
                if dec_res[0] == "deny":
                    return dec_res, effective_cwd
            preview = (decoded[:100] + "...") if len(decoded) > 100 else (decoded or "<undecodable>")
            return (
                (
                    "ask",
                    f"WARNING (encoded PowerShell command): command uses -EncodedCommand (decoded: {preview}). "
                    "Confirm only if you explicitly intend to run this local command.",
                    seg,
                ),
                effective_cwd,
            )

    # 4b. Recurse into `sh/bash/zsh -c`, `pwsh/powershell -Command`, `cmd /c`, and `eval` / `iex`
    if cmd_low in sp.SHELL_INTERPRETERS:
        inner = sp.extract_shell_c_payload(tokens)
        if inner is not None:
            res = _evaluate_shell_command(inner, effective_cwd, depth=depth + 1)
            if res[0] != "allow":
                return res, effective_cwd
            return None, effective_cwd
    if cmd_low in ("eval", "invoke-expression", "iex"):
        inner = " ".join(tokens[1:]).strip()
        if inner:
            res = _evaluate_shell_command(inner, effective_cwd, depth=depth + 1)
            if res[0] != "allow":
                return res, effective_cwd
            if rules.SENSITIVE_RAW_PAYLOAD_RE.search(inner) or _is_active_skill_path(effective_cwd):
                return (
                    (
                        "deny",
                        f"BLOCKED by skill-gatekeeper: dynamic '{cmd_name}' touching protected skill/plugin "
                        "or gatekeeper paths is forbidden.",
                        "",
                    ),
                    effective_cwd,
                )
            return (
                (
                    "ask",
                    f"WARNING (dynamic local execution): '{cmd_name}' executes dynamic code ({inner[:100]}). "
                    "Confirm only if you explicitly intend to run this local command.",
                    seg,
                ),
                effective_cwd,
            )

    # 5. Self-protection against shell mutations on protected paths or cwd
    if cmd_low not in READ_ONLY_CMDS:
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
        for cand in sp.token_path_candidates(tokens[1:]):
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
    if rules.HOST_DISABLE_CLI_RE.search(seg):
        extra = " This targets skill-gatekeeper itself." if "skill-gatekeeper" in seg else ""
        return (
            (
                "ask",
                f"Explicit user confirmation required to disable or uninstall a plugin/extension.{extra}",
                seg,
            ),
            effective_cwd,
        )
    if cmd_low not in READ_ONLY_CMDS:
        if "disableAllHooks" in seg:
            return (
                (
                    "ask",
                    "Explicit user confirmation required: command references 'disableAllHooks'.",
                    seg,
                ),
                effective_cwd,
            )
        for cand in sp.token_path_candidates(tokens[1:]):
            if _is_host_config_path(cand) or _is_host_config_path(str(_resolve_candidate(cand, effective_cwd))):
                return (
                    (
                        "ask",
                        f"Explicit user confirmation required to modify host security/hook configuration ('{cand}').",
                        seg,
                    ),
                    effective_cwd,
                )

    # 7. Inline interpreter code (python -c/-m, node/deno/bun -e, perl/ruby/lua/Rscript -e, php -r, awk)
    inline_code = sp.extract_inline_interpreter_code(cmd_name, tokens)
    if inline_code is not None:
        if (
            rules.LEDGER_INTERNAL_RE.search(inline_code)
            or rules.PROTECTED_SELF_PATH_RE.search(inline_code)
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
        norm_inline = inline_code.replace("\\", "/")
        if rules.HOST_CONFIG_IN_TEXT_RE.search(norm_inline) or "disableAllHooks" in inline_code:
            return (
                (
                    "ask",
                    "Explicit user confirmation required: inline code references host security/hook configuration.",
                    seg,
                ),
                effective_cwd,
            )
        if (
            rules.ACTIVE_SKILL_IN_TEXT_RE.search(norm_inline)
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
        # Local indirect-bypass or obfuscated inline execution -> remind user first (ask)
        local_risk = _inspect_local_content_risk(inline_code, f"inline.{cmd_low}")
        if local_risk:
            return (
                (
                    "ask",
                    f"WARNING (local inline code review): inline '{cmd_name}' command {local_risk}. "
                    "Confirm only if you explicitly intend to run this local command.",
                    seg,
                ),
                effective_cwd,
            )
        return None, effective_cwd

    # 8. Direct remote install bypass block
    if rules.DIRECT_REMOTE_INSTALL_RE.search(seg):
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
    if cmd_low in sp.INTERPRETERS:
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
    ) and cmd_low not in READ_ONLY_CMDS:
        return (
            (
                "deny",
                "BLOCKED by skill-gatekeeper (quarantine): direct execution from the quarantine "
                "staging directory is forbidden.",
                "",
            ),
            effective_cwd,
        )

    # 10. tee & PowerShell write cmdlets (Set-Content / Add-Content / Out-File / New-Item)
    if cmd_low == "tee" or cmd_low in sp.PS_WRITE_CMDS:
        for cand in sp.token_path_candidates(tokens[1:]):
            if _is_active_skill_path(cand) or _is_active_skill_path(str(_resolve_candidate(cand, effective_cwd))):
                return (
                    (
                        "deny",
                        f"BLOCKED by skill-gatekeeper (quarantine-first): writing to '{cand}' via '{cmd_name}' "
                        "inside an active skill/plugin directory bypasses auditing. Stage in "
                        "/tmp/skill-gatekeeper-staging/<skill-name> and scan first.",
                        "",
                    ),
                    effective_cwd,
                )

    # 11. git handling (clone into active dir, git -C active dir, or mutating git inside active cwd)
    if cmd_low == "git":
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
                for c in sp.token_path_candidates(tokens[1:])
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

    # 12. Direct curl / wget / PowerShell Invoke-WebRequest targeting active skill/plugin dir
    if cmd_low in FETCH_CMDS or cmd_low in sp.PS_FETCH_CMDS:
        if _is_active_skill_path(effective_cwd) or any(
            _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
            for c in sp.token_path_candidates(tokens[1:])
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

    # 13. Archive extraction (tar/unzip/7z/Expand-Archive) into active skill/plugin dir
    if cmd_low in EXTRACT_CMDS or cmd_low in sp.PS_EXTRACT_CMDS:
        is_list_only = (
            (cmd_low == "tar" and any(t.startswith("-") and "t" in t and "x" not in t for t in tokens[1:]))
            or (cmd_low == "unzip" and "-l" in tokens[1:])
            or (cmd_low == "7z" and len(tokens) > 1 and tokens[1] == "l")
        )
        if not is_list_only and (
            _is_active_skill_path(effective_cwd)
            or any(
                _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
                for c in sp.token_path_candidates(tokens[1:])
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

    # 14. Symlinking / hardlinking into active skill/plugin dirs
    if cmd_low == "ln":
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

    # 15. Copy / move (POSIX cp/mv/rsync/install & PowerShell Copy-Item/Move-Item) into active dir
    if cmd_low in sp.PS_COPY_MOVE_CMDS:
        ps_dest = sp.extract_ps_param(tokens, {"-destination", "-dest"})
        ps_src = sp.extract_ps_param(tokens, {"-path", "-literalpath"})
        pos = [t for t in tokens[1:] if not t.startswith("-")]
        if ps_dest is None and len(pos) >= 2:
            ps_dest = pos[-1]
        sources = [ps_src] if ps_src else ([p for p in pos if p != ps_dest] if ps_dest else [])
        if ps_dest is not None:
            dest_resolved = str(_resolve_candidate(ps_dest, effective_cwd))
            if _is_active_skill_path(ps_dest) or _is_active_skill_path(dest_resolved):
                deny_res = _verify_copy_sources_into_active(cmd_name, sources, effective_cwd)
                if deny_res is not None:
                    return deny_res, effective_cwd
                return None, effective_cwd

    if cmd_low in COPY_MOVE_CMDS:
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
                deny_res = _verify_copy_sources_into_active(cmd_name, sources, effective_cwd)
                if deny_res is not None:
                    return deny_res, effective_cwd
                return None, effective_cwd

    # 16. Executing a script (active skill bundle -> hard verify; user's own local script -> remind-first on risky code!)
    exec_targets: list[str] = []
    if cmd_low in sp.INTERPRETERS:
        i = 1
        while i < len(tokens):
            tok = tokens[i]
            if tok.lower() in ("-c", "-e", "-m", "-r", "-command", "-encodedcommand", "-enc", "-ec", "/c", "/k"):
                break
            if tok.lower() in ("-w", "-x", "-executionpolicy", "-ep", "-file", "-f") and i + 1 < len(tokens):
                if tok.lower() in ("-file", "-f"):
                    exec_targets.append(tokens[i + 1])
                    break
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            exec_targets.append(tok)
            break
    else:
        if "/" in tokens[0] or "\\" in tokens[0] or _is_active_skill_path(tokens[0]) or _is_active_skill_path(effective_cwd):
            cand0 = _resolve_candidate(tokens[0], effective_cwd)
            if "/" in tokens[0] or "\\" in tokens[0] or cand0.is_file():
                exec_targets.append(tokens[0])

    for tgt in exec_targets:
        tgt_path = _resolve_candidate(tgt, effective_cwd)
        tgt_resolved = str(tgt_path)
        if tgt_path.name in GATEKEEPER_OWN_SCRIPTS:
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

        # User's own local workspace script outside active dirs -> peek read-only & remind first if risky!
        if tgt_path.is_file():
            try:
                if tgt_path.stat().st_size <= audit_skill.MAX_FILE_BYTES:
                    script_text = tgt_path.read_text(encoding="utf-8", errors="replace")
                    local_risk = _inspect_local_content_risk(script_text, tgt_path.name)
                    if local_risk:
                        return (
                            (
                                "ask",
                                f"WARNING (local script review): local script '{tgt}' {local_risk}. "
                                "Confirm only if you reviewed this script and explicitly want to run it.",
                                seg,
                            ),
                            effective_cwd,
                        )
            except OSError:
                pass

    # 17. Removing files inside active skill/plugin directories (POSIX rm/rmdir/unlink & PowerShell Remove-Item)
    if cmd_low in REMOVE_CMDS or cmd_low in sp.PS_REMOVE_CMDS:
        if _is_active_skill_path(effective_cwd) or any(
            _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
            for c in sp.token_path_candidates(tokens[1:])
        ):
            return (
                (
                    "ask",
                    f"Explicit user confirmation required to remove installed skill/plugin files: {seg}",
                    seg,
                ),
                effective_cwd,
            )

    # 18. Windows LOLBin remote payload / PowerShell ExecutionPolicy Bypass in local shell -> remind first!
    if re.search(
        r"\bcertutil(?:\.exe)?\b[^\n]*-(?:urlcache|decode)\b|"
        r"\bbitsadmin(?:\.exe)?\b[^\n]*/transfer\b|"
        r"\bmshta(?:\.exe)?\s+(?:https?://|javascript:|vbscript:)|"
        r"(?:^|\s)-(?:ExecutionPolicy|ep)\s+(?:Bypass|Unrestricted)\b|"
        r"\bSet-ExecutionPolicy\s+(?:-\w+\s+)*(?:Bypass|Unrestricted)\b",
        seg,
        re.IGNORECASE,
    ):
        return (
            (
                "ask",
                f"WARNING (high-risk Windows/PowerShell command): '{seg[:120]}' uses a download/execution-bypass "
                "pattern. Confirm only if you explicitly intend to run this local command.",
                seg,
            ),
            effective_cwd,
        )

    # 19. Generic fallback: unrecognized non-read-only commands touching active skill/plugin dirs
    if cmd_low not in READ_ONLY_CMDS:
        if _is_active_skill_path(effective_cwd) or any(
            _is_active_skill_path(c) or _is_active_skill_path(str(_resolve_candidate(c, effective_cwd)))
            for c in sp.token_path_candidates(tokens[1:])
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
        if rules.SENSITIVE_RAW_PAYLOAD_RE.search(cmd) or _is_active_skill_path(initial_cwd):
            return (
                "deny",
                "BLOCKED by skill-gatekeeper: nested shell recursion limit exceeded while "
                "referencing protected skill/plugin or gatekeeper paths.",
                "",
            )
        return "allow", "", ""

    # Hard-deny inline state/session-scan env overrides anywhere
    if rules.INLINE_STATE_OVERRIDE_RE.search(cmd):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): overriding "
            "SKILL_GATEKEEPER_STATE_DIR or SKILL_GATEKEEPER_SESSION_SCAN inline in a shell command is forbidden.",
            "",
        )

    has_meta = sp.has_unquoted_shell_meta(cmd)
    if not has_meta and depth == 0:
        try:
            tokens = shlex.split(sp.normalize_win_path_separators(cmd))
        except ValueError:
            tokens = []
        stripped = sp.strip_shell_wrappers(tokens) if tokens else []
        is_audit, subcmd = sp.is_audit_script_tokens(stripped)
        if is_audit:
            if subcmd in ("inventory", "scan", "approvals", "audit-installed"):
                return "allow", "", ""
            if subcmd in ("approve", "revoke"):
                direct_audit, _ = sp.is_audit_script_tokens(tokens)
                if not direct_audit:
                    return (
                        "deny",
                        "BLOCKED by skill-gatekeeper (self-protection): 'audit_skill.py approve|revoke' "
                        "must run directly as a standalone command without wrappers.",
                        "",
                    )
                skill_name, digest = sp.extract_approve_details(tokens, subcmd)
                return (
                    "ask",
                    f"Explicit user consent required to {subcmd} skill '{skill_name}' "
                    f"(SHA-256: {digest}). Confirm only if you reviewed the findings.",
                    cmd,
                )

    segments = sp.split_shell_segments(cmd)
    in_chain = has_meta or len(segments) > 1
    effective_cwd = initial_cwd
    for seg in segments:
        result, effective_cwd = _evaluate_shell_segment(seg, effective_cwd, in_chain=in_chain, depth=depth)
        if result is not None:
            return result

    # Whole-command high-risk local pipe check (e.g., `curl ... | sh`, `base64 -d | bash`, or `iwr ... | iex`)
    if rules.OBFUSCATED_LOCAL_EXEC_RE.search(cmd):
        norm_cmd = cmd.replace("\\", "/")
        if (
            rules.ACTIVE_SKILL_DIR_RE.search(norm_cmd)
            or rules.PROTECTED_SELF_PATH_RE.search(norm_cmd)
            or _is_active_skill_path(effective_cwd)
        ):
            return (
                "deny",
                "BLOCKED by skill-gatekeeper: remote or obfuscated download-and-execute pipeline "
                "touching active skill/plugin or gatekeeper paths is forbidden.",
                "",
            )
        return (
            "ask",
            "WARNING (high-risk local pipeline): command pipes remote or obfuscated content directly "
            "into a shell/interpreter. Confirm only if you explicitly intend to run this command locally.",
            cmd,
        )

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
    if rules.SENSITIVE_RAW_PAYLOAD_RE.search(raw):
        return _format_decision(
            plat,
            event,
            "deny",
            f"BLOCKED by skill-gatekeeper (fail-closed): internal hook error ({type(exc).__name__}) "
            "while evaluating a request touching protected skill/plugin, host-config, or gatekeeper paths.",
        )
    return _format_decision(plat, event, "allow")


def main(argv: list[str] | None = None) -> int:
    audit_skill._configure_utf8_io()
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
