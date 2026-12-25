#!/usr/bin/env python3
"""Universal cross-AI hard-blocking lifecycle hook for skill-gatekeeper.

Supports:
  - antigravity (strict protojson)
  - claude-code / codex
  - cursor
  - gemini-cli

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

SESSION_REMINDER = (
    "skill-gatekeeper is ACTIVE. Before downloading, installing, enabling, updating, "
    "or executing any other skill or plugin: (1) verify install/active status and shadowing, "
    "(2) quarantine unverified packages outside active skill directories, (3) run "
    "audit_skill.py scan and compare permissions against declared purpose, (4) BLOCK first "
    "on any unnecessary or risky permission and alert the user with evidence + SHA-256 hash, "
    "and (5) resume queued skills only after explicit per-skill consent."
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

QUARANTINE_DIR_RE = re.compile(
    r"(?:^|/)(?:skill-gatekeeper-staging|\.skill-gatekeeper-staging)(?:/|$)"
)

# Self-protection patterns for paths targeted by write/edit/delete/shell mutation
PROTECTED_SELF_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"\.skill-gatekeeper(?:/|$)|"
    r"approvals\.json$|"
    r"(?:skills|plugins)/skill-gatekeeper(?:/|$)|"
    r"skill-gatekeeper/(?:hooks\.json|hooks/hooks\.json|plugin\.json|scripts/)"
    r")|"
    r"(?:^|/)(?:gatekeeper_hook\.py|audit_skill\.py)$"
)

DIRECT_REMOTE_INSTALL_RE = re.compile(
    r"\b(?:agy\s+plugin\s+install|claude\s+plugin\s+install|gemini\s+extensions\s+install|"
    r"npx\s+(?:-y\s+)?skills\s+add|npx\s+(?:-y\s+)?clawhub)\b"
)

SHELL_CHAIN_RE = re.compile(r"(&&|\|\||;|\||`|\$\(|\r|\n|[><])")
SHELL_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\||\r|\n)\s*")
INLINE_STATE_OVERRIDE_RE = re.compile(r"(?:^|[\s;|&])SKILL_GATEKEEPER_STATE_DIR\s*=")

INTERPRETERS = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "source",
    ".",
}

COPY_MOVE_CMDS = {"cp", "mv", "rsync", "install", "ln"}
EXTRACT_CMDS = {"tar", "unzip", "7z"}
FETCH_CMDS = {"git", "curl", "wget"}
MUTATION_CMDS = {
    "rm",
    "mv",
    "cp",
    "rsync",
    "install",
    "ln",
    "touch",
    "truncate",
    "chmod",
    "chown",
    "tee",
    "sed",
    "dd",
    "unlink",
    "mkdir",
    "rmdir",
    "perl",
    "python",
    "python3",
    "node",
}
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
    "grep",
    "rg",
    "diff",
}

ACTIVE_COMPONENT_NAMES = {"hooks.json", "mcp_config.json", ".mcp.json"}


def _norm_path(raw: str) -> str:
    expanded = os.path.expanduser(raw.strip())
    return expanded.replace("\\", "/")


def _resolve_candidate(raw: str, cwd: str) -> Path:
    expanded = os.path.expanduser(raw.strip())
    p = Path(expanded)
    if not p.is_absolute():
        p = Path(cwd) / p
    return p


def _is_active_skill_path(raw_path: str) -> bool:
    norm = _norm_path(raw_path)
    return bool(ACTIVE_SKILL_DIR_RE.search(norm) or ACTIVE_INDEX_CONFIG_RE.search(norm))


def _is_protected_self_path(raw_path: str) -> bool:
    norm = _norm_path(raw_path)
    if PROTECTED_SELF_PATH_RE.search(norm):
        return True
    # Also guard the state directory override path itself if configured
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
        args = tc.get("args") or {}
        if name == "run_command":
            return "shell", args
        if name in ("write_to_file", "replace_file_content", "multi_replace_file_content"):
            return "write", args
        return "other", args

    event = _get_event(payload)
    if platform == "cursor" and event == "beforeShellExecution":
        return "shell", {"CommandLine": payload.get("command", "")}

    name = str(payload.get("tool_name", ""))
    args = payload.get("tool_input") or {}
    if not isinstance(args, dict):
        args = {}

    if name in ("Bash", "Shell", "run_shell_command", "shell", "terminal"):
        return "shell", args
    if name in ("Write", "Edit", "MultiEdit", "Delete", "NotebookEdit", "write_file", "replace"):
        return "write", args
    return "other", args


def _format_session_start(platform: str) -> dict[str, Any]:
    if platform == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": SESSION_REMINDER}}]}
    if platform == "cursor":
        return {"additional_context": SESSION_REMINDER}
    if platform == "gemini-cli":
        return {"systemMessage": SESSION_REMINDER}
    # claude-code / codex
    return {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": SESSION_REMINDER,
        }
    }


def _format_decision(platform: str, decision: str, reason: str = "") -> dict[str, Any]:
    """decision is one of: 'allow', 'deny', 'ask'."""
    if platform == "antigravity":
        if decision == "allow":
            return {"decision": "allow"}
        if decision == "ask":
            return {"decision": "force_ask", "reason": reason}
        return {"decision": "deny", "reason": reason}

    if platform == "cursor":
        if decision == "allow":
            return {"permission": "allow"}
        return {"permission": decision, "userMessage": reason, "agentMessage": reason}

    if platform == "gemini-cli":
        if decision == "allow":
            return {"decision": "allow"}
        return {"decision": decision, "reason": reason}

    # claude-code / codex (allow returns {} so user settings are never weakened)
    if decision == "allow":
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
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
        f"python3 ./skills/skill-gatekeeper/scripts/audit_skill.py approve "
        f"{skill_name} --hash {content_hash}"
    )


def _extract_write_target_and_content(args: dict[str, Any]) -> tuple[str, str]:
    target = str(
        args.get("TargetFile")
        or args.get("file_path")
        or args.get("path")
        or ""
    )
    chunks: list[str] = []
    for key in ("CodeContent", "content", "ReplacementContent", "new_string", "new_source"):
        val = args.get(key)
        if isinstance(val, str):
            chunks.append(val)
    for list_key in ("ReplacementChunks", "edits"):
        items = args.get(list_key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    for k in ("ReplacementContent", "new_string"):
                        if isinstance(item.get(k), str):
                            chunks.append(item[k])
    return target, "\n".join(chunks)


def _evaluate_write(args: dict[str, Any], cwd: str) -> tuple[str, str]:
    target, content = _extract_write_target_and_content(args)
    if not target:
        return "allow", ""

    resolved = str(_resolve_candidate(target, cwd))

    # 1. Self-protection
    if _is_protected_self_path(target) or _is_protected_self_path(resolved):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): direct edits or writes to "
            "skill-gatekeeper files, hooks, scripts, or approvals.json are forbidden. "
            "Use standalone 'audit_skill.py approve|revoke' with explicit user confirmation.",
        )

    # Normal project files outside active skill/plugin dirs pass immediately
    if not (_is_active_skill_path(target) or _is_active_skill_path(resolved)):
        return "allow", ""

    # Determine file metadata
    tpath = Path(resolved)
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
    is_script = ext in audit_skill.SCRIPT_EXTENSIONS or "scripts" in [p.lower() for p in parts[:-1]]
    is_doc = ext in {".md", ".txt"} and not is_active_component and not is_script

    skill_name = _skill_name_from_active_path(resolved) or tpath.parent.name or tpath.stem
    content_hash = _hash_bytes(tpath.name, content.encode("utf-8"))

    # Check if exact skill dir hash or content hash is approved
    if audit_skill.is_approved(skill_name, content_hash):
        return "allow", ""

    findings = audit_skill.scan_text(content, filename=tpath.name)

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
                "Writing active hooks, MCP server config, or skill/plugin registry into active directory.",
            ),
        )
        return "deny", _format_block_reason("active-config-write", skill_name, content_hash, findings)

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
                "Writing executable script directly into active skill directory without approval.",
            ),
        )
        return "deny", _format_block_reason("active-script-write", skill_name, content_hash, findings)

    if is_doc and not findings:
        return "allow", ""

    if findings:
        return "deny", _format_block_reason("active-file-write", skill_name, content_hash, findings)

    return "allow", ""


def _hash_bytes(filename: str, data: bytes) -> str:
    import hashlib

    h = hashlib.sha256()
    h.update(filename.encode("utf-8"))
    h.update(b"\x00")
    h.update(data)
    h.update(b"\x00")
    return h.hexdigest()


def _skill_name_from_active_path(path_str: str) -> str | None:
    norm = _norm_path(path_str)
    m = re.search(
        r"(?:^|/)(?:skills|plugins|extensions)/([^/]+)(?:/|$)",
        norm,
    )
    if m:
        return m.group(1)
    return None


def _active_skill_root(path_str: str) -> Path | None:
    norm = _norm_path(path_str)
    m = re.search(
        r"^(.*?/(?:\.agents|\.agent|_agents|_agent|\.claude|\.codex|\.cursor|\.gemini/config|\.gemini|\.github|\.copilot|\.windsurf|\.codeium/windsurf)/(?:skills|plugins|extensions)/[^/]+)(?:/|$)",
        norm,
    )
    if m:
        return Path(m.group(1))
    return None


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
        # Skip simple interpreter flags like -u, -B
        while idx < len(tokens) and tokens[idx].startswith("-") and tokens[idx] not in ("-c", "-m"):
            idx += 1
        if idx >= len(tokens):
            return False, None
        if tokens[idx] in ("-c", "-m"):
            return False, None
    if Path(tokens[idx]).name == "audit_skill.py":
        subcmd = tokens[idx + 1] if idx + 1 < len(tokens) else None
        return True, subcmd
    return False, None


def _check_shell_segment_self_protection(seg: str, tokens: list[str]) -> tuple[str, str] | None:
    if not tokens:
        return None
    cmd_name = Path(tokens[0]).name

    is_audit, subcmd = _is_audit_script_tokens(tokens)
    if is_audit:
        # Allowed read-only or handled by approval gating separately
        if subcmd in ("inventory", "scan", "approvals", "approve", "revoke"):
            return None

    # Block redirections writing into protected self paths (excluding staging dirs)
    if re.search(
        r">{1,2}\s*[\"']?[^;\n]*(?:\.skill-gatekeeper(?:/|$)|approvals\.json|"
        r"(?:skills|plugins)/skill-gatekeeper|skill-gatekeeper/(?:hooks|plugin\.json|scripts)|"
        r"gatekeeper_hook\.py|audit_skill\.py)",
        seg,
    ):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): shell redirection targeting "
            "skill-gatekeeper files or approvals.json is forbidden.",
        )

    if cmd_name in MUTATION_CMDS:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            if _is_protected_self_path(tok):
                return (
                    "deny",
                    "BLOCKED by skill-gatekeeper (self-protection): mutating skill-gatekeeper "
                    "files, hooks, scripts, or approvals.json via shell is forbidden.",
                )
    return None


def _evaluate_shell_segment(seg: str, cwd: str) -> tuple[str, str] | None:
    """Return (decision, reason) if this segment should deny/ask, or None to continue."""
    try:
        tokens = shlex.split(seg)
    except ValueError:
        if ACTIVE_SKILL_DIR_RE.search(seg) or PROTECTED_SELF_PATH_RE.search(seg):
            return (
                "deny",
                "BLOCKED by skill-gatekeeper: could not safely parse shell command touching "
                "protected skill/plugin paths.",
            )
        return None

    if not tokens:
        return None

    # 1. Self-protection
    prot = _check_shell_segment_self_protection(seg, tokens)
    if prot:
        return prot

    cmd_name = Path(tokens[0]).name

    # Skip read-only audit_skill.py calls
    is_audit, subcmd = _is_audit_script_tokens(tokens)
    if is_audit and subcmd in ("inventory", "scan", "approvals"):
        return None

    # 2. Direct remote install bypass block
    if DIRECT_REMOTE_INSTALL_RE.search(seg):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (quarantine-first): direct plugin/skill installation "
            "bypasses auditing. Fetch/stage into /tmp/skill-gatekeeper-staging/<skill-name> first, "
            "run audit_skill.py scan, and alert the user if any findings exist.",
        )

    # 3. Direct git clone / curl / wget targeting active skill/plugin dir
    if cmd_name in FETCH_CMDS:
        for tok in tokens[1:]:
            if _is_active_skill_path(tok):
                return (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine-first): downloading or cloning "
                    "directly into an active skill/plugin directory is forbidden. Stage into "
                    "/tmp/skill-gatekeeper-staging/<skill-name> first and run audit_skill.py scan.",
                )

    # 4. Quarantine script execution block
    if cmd_name in INTERPRETERS:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            if _is_quarantine_path(tok):
                return (
                    "deny",
                    "BLOCKED by skill-gatekeeper (quarantine): executing or sourcing scripts "
                    "inside the quarantine staging directory is forbidden.",
                )
    elif _is_quarantine_path(tokens[0]) and cmd_name not in READ_ONLY_CMDS:
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (quarantine): direct execution from the quarantine "
            "staging directory is forbidden.",
        )

    # 5. Extract archive into active skill/plugin dir (unverifiable statically)
    if cmd_name in EXTRACT_CMDS:
        if any(_is_active_skill_path(tok) for tok in tokens[1:]):
            return (
                "deny",
                "BLOCKED by skill-gatekeeper (quarantine-first): extracting an archive directly "
                "into an active skill/plugin directory is forbidden. Extract into "
                "/tmp/skill-gatekeeper-staging/<skill-name> and run audit_skill.py scan first.",
            )

    # 6. Copy / move / link into active skill/plugin dir
    if cmd_name in COPY_MOVE_CMDS:
        positional = [tok for tok in tokens[1:] if not tok.startswith("-")]
        if len(positional) >= 2:
            dest_raw = positional[-1]
            # Handle -t <dir> / --target-directory=<dir>
            for i, tok in enumerate(tokens[1:], start=1):
                if tok in ("-t", "--target-directory") and i + 1 < len(tokens):
                    dest_raw = tokens[i + 1]
                    break
                if tok.startswith("--target-directory="):
                    dest_raw = tok.split("=", 1)[1]
                    break
            dest_resolved = str(_resolve_candidate(dest_raw, cwd))
            if _is_active_skill_path(dest_raw) or _is_active_skill_path(dest_resolved):
                sources = [p for p in positional if p != dest_raw]
                if not sources:
                    return (
                        "deny",
                        "BLOCKED by skill-gatekeeper: could not determine source path for install into active skill directory.",
                    )
                for src_raw in sources:
                    src_path = _resolve_candidate(src_raw, cwd)
                    if not src_path.exists() and not src_path.is_symlink():
                        return (
                            "deny",
                            f"BLOCKED by skill-gatekeeper: source '{src_raw}' could not be statically "
                            "verified before copying into an active skill/plugin directory.",
                        )
                    report = audit_skill.scan_skill_dir(src_path)
                    if report["verdict"] == "BLOCKED" and not audit_skill.is_approved(
                        report["skill"], report["content_hash"]
                    ):
                        return (
                            "deny",
                            _format_block_reason(
                                f"{cmd_name}-to-active-dir",
                                report["skill"],
                                report["content_hash"],
                                report["findings"],
                            ),
                        )
                return None

    # 7. Executing a script inside an active skill/plugin directory
    exec_targets: list[str] = []
    if cmd_name in INTERPRETERS:
        for tok in tokens[1:]:
            if tok.startswith("-"):
                if tok in ("-c", "-e"):
                    break
                continue
            exec_targets.append(tok)
            break
    else:
        if "/" in tokens[0] or _is_active_skill_path(tokens[0]):
            exec_targets.append(tokens[0])

    for tgt in exec_targets:
        tgt_resolved = str(_resolve_candidate(tgt, cwd))
        if Path(tgt_resolved).name in ("audit_skill.py", "gatekeeper_hook.py"):
            continue
        if _is_active_skill_path(tgt) or _is_active_skill_path(tgt_resolved):
            skill_root = _active_skill_root(tgt_resolved) or _active_skill_root(tgt)
            if skill_root is None or not skill_root.exists():
                return (
                    "deny",
                    f"BLOCKED by skill-gatekeeper: cannot locate skill bundle for '{tgt}' prior to execution.",
                )
            report = audit_skill.scan_skill_dir(skill_root)
            if report["verdict"] == "BLOCKED" and not audit_skill.is_approved(
                report["skill"], report["content_hash"]
            ):
                return (
                    "deny",
                    _format_block_reason(
                        "script-execution",
                        report["skill"],
                        report["content_hash"],
                        report["findings"],
                    ),
                )

    return None


def _evaluate_shell(args: dict[str, Any], cwd: str) -> tuple[str, str]:
    cmd = str(args.get("CommandLine") or args.get("command") or "").strip()
    if not cmd:
        return "allow", ""

    cmd_cwd = str(args.get("Cwd") or cwd)

    # Hard-deny inline state dir override anywhere
    if INLINE_STATE_OVERRIDE_RE.search(cmd):
        return (
            "deny",
            "BLOCKED by skill-gatekeeper (self-protection): overriding SKILL_GATEKEEPER_STATE_DIR "
            "inline in a shell command is forbidden.",
        )

    # Handle audit_skill.py invocations explicitly
    if "audit_skill.py" in cmd:
        has_chain = bool(SHELL_CHAIN_RE.search(cmd))
        try:
            tokens = shlex.split(cmd)
        except ValueError:
            tokens = []
        is_audit, subcmd = _is_audit_script_tokens(tokens) if not has_chain else (False, None)
        if re.search(r"\baudit_skill\.py\b[^\n]*\b(?:approve|revoke)\b", cmd):
            if has_chain or not is_audit or subcmd not in ("approve", "revoke"):
                return (
                    "deny",
                    "BLOCKED by skill-gatekeeper (self-protection): 'audit_skill.py approve|revoke' "
                    "must run as a standalone command with no chaining, pipes, redirection, or substitution.",
                )
            # Extract skill name & hash for clear user confirmation prompt
            skill_name = tokens[tokens.index(subcmd) + 1] if tokens.index(subcmd) + 1 < len(tokens) else "<unknown>"
            digest = "<not specified>"
            if "--hash" in tokens and tokens.index("--hash") + 1 < len(tokens):
                digest = tokens[tokens.index("--hash") + 1]
            return (
                "ask",
                f"Explicit user consent required to {subcmd} skill '{skill_name}' "
                f"(SHA-256: {digest}). Confirm only if you reviewed the findings.",
            )
        if not has_chain and is_audit and subcmd in ("inventory", "scan", "approvals"):
            return "allow", ""

    # Split chained segments and evaluate every segment
    segments = [s.strip() for s in SHELL_SPLIT_RE.split(cmd) if s.strip()]
    for seg in segments:
        result = _evaluate_shell_segment(seg, cmd_cwd)
        if result is not None:
            return result

    return "allow", ""


def evaluate_hook(payload: dict[str, Any], platform: str = "auto") -> dict[str, Any]:
    plat = _detect_platform(payload, platform)
    event = _get_event(payload)

    if event in ("SessionStart", "sessionStart"):
        return _format_session_start(plat)

    cwd = _get_cwd(payload)
    kind, args = _extract_tool_info(payload, plat)

    if kind == "write":
        decision, reason = _evaluate_write(args, cwd)
    elif kind == "shell":
        decision, reason = _evaluate_shell(args, cwd)
    else:
        decision, reason = "allow", ""

    return _format_decision(plat, decision, reason)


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
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except json.JSONDecodeError:
        payload = {}

    result = evaluate_hook(payload, platform=args.platform)
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
