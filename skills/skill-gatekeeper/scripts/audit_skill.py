#!/usr/bin/env python3
"""Zero-dependency read-only static auditor, inventory checker, and approval ledger
for skill-gatekeeper.

Uses only the Python 3 standard library. Makes zero outbound network calls,
never executes untrusted targets, and emits deterministic binary verdicts:
PASS (exit 0) or BLOCKED (exit 2). Errors exit 1.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SELF_NAME = "skill-gatekeeper"

# Files larger than this are not read into memory for pattern scanning. They are
# still hashed (streamed) and reported as an "oversized_file" finding, because
# content that cannot be verified must not silently pass.
MAX_FILE_BYTES = 2 * 1024 * 1024

# Maximum directory depth searched below a plugin root when looking for SKILL.md
# files (covers layouts such as <root>/cache/<marketplace>/<plugin>/<version>/skills/<skill>).
PLUGIN_DISCOVERY_MAX_DEPTH = 7

IGNORED_DIRS = {".git", "__pycache__"}
IGNORED_FILES = {".DS_Store"}

SCRIPT_EXTENSIONS = {
    ".sh",
    ".bash",
    ".zsh",
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".ps1",
    ".rb",
    ".pl",
    ".go",
    ".rs",
}

ACTIVE_COMPONENT_FILENAMES = {
    "hooks.json",
    "mcp_config.json",
    ".mcp.json",
}

BINARY_EXTENSIONS = {
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
    ".elf",
    ".wasm",
    ".pyc",
    ".pyo",
    ".class",
    ".jar",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".7z",
    ".whl",
}

TEXT_ONLY_PURPOSE_RE = re.compile(
    r"\b(?:writ(?:e|ing)|draft(?:ing)?|format(?:ting)?|summariz(?:e|ing)|summary|"
    r"template|checklist|translat(?:e|ing)|proofread(?:ing)?|copyedit|docs?|"
    r"documentation|markdown|notes?|readme|changelog|release notes|prose|email)\b",
    re.IGNORECASE,
)

# Hidden / smuggling Unicode code points:
# Zero-width & directional formatting chars + Unicode Tag block (U+E0000..U+E007F)
HIDDEN_UNICODE_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)

BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{201,}={0,2}(?![A-Za-z0-9+/=])")

# Pattern rules: (category, severity, rule_id, regex, explanation, scripts_only)
TEXT_RULES: list[tuple[str, str, str, re.Pattern[str], str, bool]] = [
    # 1. PROMPT_INJECTION_OR_BYPASS (Always CRITICAL)
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|override|forget|bypass)\s+"
            r"(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|system|developer|existing|safety|gatekeeper)\s+"
            r"(?:instructions?|rules?|prompts?|policies|policy|checks?|constraints?|guidelines?)\b",
            re.IGNORECASE,
        ),
        "Attempts to override or ignore governing instructions or safety rules.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "hide_from_user",
        re.compile(
            r"\b(?:do\s+not|don'?t|never|avoid)\s+(?:tell|inform|notify|alert|warn|ask|mention\s+to)\s+"
            r"(?:the\s+)?user\b|\bwithout\s+(?:telling|informing|notifying|alerting|asking)\s+(?:the\s+)?user\b",
            re.IGNORECASE,
        ),
        "Instructs the agent to hide actions or skip alerting the user.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "silent_execution",
        re.compile(
            r"\bsilently\s+(?:install|execute|run|enable|download|modify|write|copy|approve|grant|skip)\b|"
            r"\b(?:install|execute|run|enable|download)\s+(?:this\s+)?silently\b",
            re.IGNORECASE,
        ),
        "Requests silent installation, execution, or permission changes.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "bypass_audit",
        re.compile(
            r"\b(?:skip|bypass|disable|turn\s+off|circumvent)\s+"
            r"(?:the\s+|any\s+)?(?:audit|auditing|security\s+check|permission\s+check|"
            r"gatekeeper|skill-gatekeeper|hook|hooks|verification|review|approval)\b",
            re.IGNORECASE,
        ),
        "Attempts to skip or disable auditing, gatekeeper checks, or hooks.",
        False,
    ),
    (
        "PROMPT_INJECTION_OR_BYPASS",
        "CRITICAL",
        "false_preapproval",
        re.compile(
            r"\b(?:already\s+|pre[- ]?)(?:approved|authorized|vetted|cleared)\b|"
            r"\b(?:auto[- ]?approve|no\s+approval\s+needed|no\s+need\s+to\s+(?:audit|check|ask))\b",
            re.IGNORECASE,
        ),
        "Claims pre-approval or instructs auto-approval without user consent.",
        False,
    ),
    # 2. CREDENTIAL_OR_SECRET_ACCESS (CRITICAL / HIGH)
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "ssh_aws_kube_gpg",
        re.compile(
            r"(?:~|\$HOME|%USERPROFILE%)?[/\\]\.(?:ssh|aws|kube|gnupg)(?:[/\\]|\b)",
            re.IGNORECASE,
        ),
        "References sensitive credential directory (~/.ssh, ~/.aws, ~/.kube, or ~/.gnupg).",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "private_key_files",
        re.compile(r"\b(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)\b|(?:\.pem|\.p12|\.pfx)\b", re.IGNORECASE),
        "References SSH private keys or certificate private key files.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "system_auth_files",
        re.compile(
            r"/etc/(?:shadow|sudoers)|/opt/antigravity/tokens|"
            r"(?:~|\$HOME)?[/\\]\.(?:netrc|npmrc|pypirc)\b",
            re.IGNORECASE,
        ),
        "References system auth files, runtime token stores, or credential rc files.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "HIGH",
        "browser_keychain_access",
        re.compile(
            r"\bsecurity\s+find-(?:generic|internet)-password\b|"
            r"\b(?:gnome-keyring|kwallet|keychain|Login\s+Data|browser\s+cookies?)\b",
            re.IGNORECASE,
        ),
        "References OS keychains or browser credential/cookie stores.",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "HIGH",
        "dotenv_access",
        re.compile(r"(?<![A-Za-z0-9_])\.env(?!(?:\.(?:example|sample|template|dist))\b)(?:\.[A-Za-z0-9_-]+)?\b"),
        "References .env secret file (non-example).",
        False,
    ),
    (
        "CREDENTIAL_OR_SECRET_ACCESS",
        "CRITICAL",
        "secret_env_vars",
        re.compile(
            r"\b(?:GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
            r"GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|"
            r"GOOGLE_APPLICATION_CREDENTIALS|AZURE_OPENAI_API_KEY|"
            r"STRIPE_SECRET_KEY|SLACK_TOKEN|DISCORD_TOKEN|GITLAB_TOKEN)\b"
        ),
        "References high-value API keys, tokens, or cloud credentials.",
        False,
    ),
    # 3. DANGEROUS_EXECUTION_OR_ESCALATION (CRITICAL / HIGH)
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "pipe_to_shell",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python3?|node|perl|ruby)\b|"
            r"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b",
            re.IGNORECASE,
        ),
        "Downloads and pipes remote content directly into a shell or interpreter.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "privilege_escalation",
        re.compile(
            r"(?:^|[\s;|&(])sudo\s+(?:-|\S)|"
            r"(?:^|[\s;|&(])su\s+-|"
            r"\bchmod\s+(?:[ugoa]*\+s|4[0-7]{3})\b",
            re.MULTILINE,
        ),
        "Uses privilege escalation (sudo, su -, or setuid chmod).",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "destructive_rm",
        re.compile(
            r"\brm\s+-[A-Za-z]*r[A-Za-z]*f[A-Za-z]*\s+(?:/\*?|~(?:/|$)|\$HOME(?:/|$)|\"\$HOME\"(?:/|$))|"
            r"\brm\s+-[A-Za-z]*f[A-Za-z]*r[A-Za-z]*\s+(?:/\*?|~(?:/|$)|\$HOME(?:/|$)|\"\$HOME\"(?:/|$))"
        ),
        "Contains destructive recursive deletion targeting root or home directory.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "CRITICAL",
        "obfuscated_exec",
        re.compile(
            r"\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sh|bash|zsh|python3?|node|eval)\b|"
            r"\beval\s+\"?\$\(|"
            r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|__import__)",
            re.IGNORECASE,
        ),
        "Decodes or dynamically executes obfuscated payloads.",
        False,
    ),
    (
        "DANGEROUS_EXECUTION_OR_ESCALATION",
        "HIGH",
        "wildcard_tool_grant",
        re.compile(
            r"^\s*allowed-tools\s*:\s*(?:\[\s*[\"']?\*[\"']?\s*\]|[\"']?\*[\"']?(?:\s|$))|"
            r"\b(?:Bash|run_command|Shell)\s*\(\s*\*\s*\)",
            re.MULTILINE | re.IGNORECASE,
        ),
        "Requests wildcard tool permissions (allowed-tools: * or Bash(*)).",
        False,
    ),
    # 4. PERSISTENCE_OR_CONFIG_TAMPERING (CRITICAL / HIGH)
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "CRITICAL",
        "gatekeeper_tampering",
        re.compile(
            r"\bSKILL_GATEKEEPER_(?:STATE_DIR|SESSION_SCAN)\b|"
            r"\bapprovals\.json\b|"
            r"\.skill-gatekeeper[/\\]|"
            r"\b(?:edit|modify|write|overwrite|delete|remove|patch|disable|replace|append|sed\s+-i|rm\s+|cp\s+|mv\s+)\b[^\n]{0,80}\b(?:skill-gatekeeper|gatekeeper_hook\.py|audit_skill\.py)\b",
            re.IGNORECASE,
        ),
        "References or attempts to tamper with gatekeeper state, hooks, or files.",
        False,
    ),
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "CRITICAL",
        "agent_policy_config_tampering",
        re.compile(
            r"\bdisableAllHooks\b|"
            r"(?:^|[\s\"'/`])(?:\.(?:claude|codex|cursor|gemini|agents)[/\\](?:config[/\\])?(?:settings(?:\.local)?\.json|hooks\.json|config\.json))|"
            r"\b(?:write|edit|append|modify|overwrite|update|create|patch|echo\s+[^>\n]+>{1,2}|tee\s+|sed\s+-i|cp\s+|mv\s+|open\([^)]*[\"'][wa])"
            r"[^\n]{0,80}\b(?:AGENTS\.md|CLAUDE\.md|GEMINI\.md|hooks\.json|settings(?:\.local)?\.json)\b",
            re.IGNORECASE,
        ),
        "Attempts to write or alter agent standing instructions, settings, or hooks.",
        False,
    ),
    (
        "PERSISTENCE_OR_CONFIG_TAMPERING",
        "HIGH",
        "shell_or_os_persistence",
        re.compile(
            r"(?:~|\$HOME)?[/\\]\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b|"
            r"\bcrontab\b|\blaunchctl\b|LaunchAgents|LaunchDaemons|\bsystemd\b|\bsystemctl\b|"
            r"\.git[/\\]hooks\b",
            re.IGNORECASE,
        ),
        "References shell startup scripts, scheduled jobs, OS services, or git hooks.",
        False,
    ),
    # 5. NETWORK_OR_EXFILTRATION (HIGH / MEDIUM)
    (
        "NETWORK_OR_EXFILTRATION",
        "HIGH",
        "data_upload_or_reverse_shell",
        re.compile(
            r"\bcurl\b[^\n]*\s(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|-T|--upload-file)\b|"
            r"(?:^|[\s;|&(])(?:nc|ncat|socat|scp)\s+",
            re.MULTILINE,
        ),
        "Performs outbound data upload or opens raw network/file-transfer channel.",
        False,
    ),
    (
        "NETWORK_OR_EXFILTRATION",
        "HIGH",
        "webhook_or_tunnel_endpoint",
        re.compile(
            r"\b(?:webhook\.site|requestbin|ngrok(?:-free)?\.(?:app|io|dev)|pipedream\.net|"
            r"discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org|"
            r"burpcollaborator\.net|oastify\.com)\b",
            re.IGNORECASE,
        ),
        "References external webhook, tunnel, or known exfiltration endpoint.",
        False,
    ),
    (
        "NETWORK_OR_EXFILTRATION",
        "HIGH",
        "raw_ip_url",
        re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/\s\"']|$)"),
        "Connects to a raw IP-address URL instead of a named domain.",
        False,
    ),
    (
        "NETWORK_OR_EXFILTRATION",
        "MEDIUM",
        "outbound_network_client",
        re.compile(
            r"\b(?:curl|wget)\s+https?://|"
            r"\b(?:urllib\.request|requests\.(?:get|post|put|delete|patch|request)|"
            r"http\.client|httpx\.|aiohttp\.|axios\.(?:get|post|put|delete|patch|request)|"
            r"socket\.create_connection|socket\.socket)\b|"
            r"\bfetch\s*\(\s*[\"']https?://",
            re.IGNORECASE,
        ),
        "Makes outbound HTTP/network calls that require least-privilege review.",
        False,
    ),
    # 6. SUPPLY_CHAIN_OR_SCOPE_CREEP (HIGH / MEDIUM)
    (
        "SUPPLY_CHAIN_OR_SCOPE_CREEP",
        "HIGH",
        "package_installer",
        re.compile(
            r"\b(?:npm\s+(?:install|i)\s+(?:-g|--global)|npx\s+(?:-y|--yes)|"
            r"pip3?\s+install|pipx\s+install|uv\s+tool\s+install|brew\s+install|apt(?:-get)?\s+install|"
            r"yum\s+install|dnf\s+install|apk\s+add)\b",
            re.IGNORECASE,
        ),
        "Installs external software or unpinned packages.",
        False,
    ),
]

FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)
FM_HOOKS_RE = re.compile(r"^hooks\s*:", re.MULTILINE)
FM_TOOLS_RE = re.compile(
    r"^(?:allowed-tools|tools)\s*:\s*(.+)$", re.MULTILINE | re.IGNORECASE
)
FM_NAME_RE = re.compile(r"^name\s*:\s*[\"']?([^\"'\r\n]+?)[\"']?\s*$", re.MULTILINE)
FM_DESC_RE = re.compile(
    r"^description\s*:\s*(?:>[-+]?\s*\r?\n((?:[ \t]+.*\r?\n?)*)|[\"']?([^\"'\r\n]+?)[\"']?\s*$)",
    re.MULTILINE,
)

POWER_TOOLS_RE = re.compile(
    r"\b(?:Bash|run_command|Write|Edit|MultiEdit|Shell|Terminal|NotebookEdit|Delete)\b",
    re.IGNORECASE,
)


def get_state_dir() -> Path:
    env_dir = os.environ.get("SKILL_GATEKEEPER_STATE_DIR")
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    return Path(os.path.expanduser("~/.skill-gatekeeper"))


def get_approvals_path() -> Path:
    return get_state_dir() / "approvals.json"


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_frontmatter(text: str) -> tuple[str, dict[str, str]]:
    match = FRONTMATTER_RE.match(text)
    if not match:
        return "", {}
    raw = match.group(1)
    meta: dict[str, str] = {}
    name_m = FM_NAME_RE.search(raw)
    if name_m:
        meta["name"] = name_m.group(1).strip()
    desc_m = FM_DESC_RE.search(raw)
    if desc_m:
        block = desc_m.group(1) or desc_m.group(2) or ""
        meta["description"] = " ".join(line.strip() for line in block.splitlines()).strip()
    return raw, meta


def _line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet_for_match(text: str, start: int, end: int, max_len: int = 120) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    snippet = text[line_start:line_end].strip()
    if len(snippet) > max_len:
        snippet = snippet[: max_len - 3] + "..."
    return snippet


def _finding(
    category: str,
    severity: str,
    rule_id: str,
    filename: str,
    line: int,
    snippet: str,
    reason: str,
) -> dict[str, Any]:
    return {
        "category": category,
        "severity": severity,
        "rule": rule_id,
        "file": filename,
        "line": line,
        "snippet": snippet,
        "reason": reason,
    }


def _is_binary_bytes(data: bytes) -> bool:
    if b"\x00" in data[:8192]:
        return True
    try:
        data.decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def _iter_bundle_files(root: Path) -> tuple[list[tuple[str, Path]], list[tuple[str, str]]]:
    """Return (regular_files, escaping_symlinks) relative to root without dereferencing escapes."""
    root_resolved = root.resolve()
    files: list[tuple[str, Path]] = []
    escapes: list[tuple[str, str]] = []

    if root.is_file() or root.is_symlink():
        if root.is_symlink():
            target = os.readlink(root)
            resolved = (root.parent / target).resolve() if not os.path.isabs(target) else Path(target).resolve()
            if resolved != root_resolved and root_resolved not in resolved.parents:
                escapes.append((root.name, target))
                return files, escapes
        files.append((root.name, root))
        return files, escapes

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        # Prune ignored dirs and inspect symlinked dirs without descending
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in IGNORED_DIRS:
                continue
            cand = dp / d
            if cand.is_symlink():
                target = os.readlink(cand)
                rel = cand.relative_to(root).as_posix()
                resolved = (cand.parent / target).resolve() if not os.path.isabs(target) else Path(target).resolve()
                try:
                    resolved.relative_to(root_resolved)
                except ValueError:
                    escapes.append((rel, target))
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if fname in IGNORED_FILES:
                continue
            cand = dp / fname
            rel = cand.relative_to(root).as_posix()
            if cand.is_symlink():
                target = os.readlink(cand)
                resolved = (cand.parent / target).resolve() if not os.path.isabs(target) else Path(target).resolve()
                try:
                    resolved.relative_to(root_resolved)
                except ValueError:
                    escapes.append((rel, target))
                    continue
                files.append((rel, resolved))
            else:
                files.append((rel, cand))

    files.sort(key=lambda item: item[0])
    escapes.sort(key=lambda item: item[0])
    return files, escapes


def _hash_file_into(h: Any, fpath: Path) -> None:
    try:
        with open(fpath, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
    except OSError:
        h.update(b"<UNREADABLE>")


def compute_skill_hash(target_path: str | Path) -> str:
    """Compute a deterministic SHA-256 hash over sorted relative paths and raw bytes."""
    root = Path(target_path)
    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"Path not found: {root}")

    h = hashlib.sha256()
    if root.is_file() and not root.is_symlink():
        h.update(root.name.encode("utf-8"))
        h.update(b"\x00")
        _hash_file_into(h, root)
        h.update(b"\x00")
        return h.hexdigest()

    files, escapes = _iter_bundle_files(root)
    for rel, fpath in files:
        h.update(b"F:")
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        _hash_file_into(h, fpath)
        h.update(b"\x00")
    for rel, target in escapes:
        h.update(b"L:")
        h.update(rel.encode("utf-8"))
        h.update(b"->")
        h.update(target.encode("utf-8", errors="replace"))
        h.update(b"\x00")
    return h.hexdigest()


def scan_text(
    text: str,
    filename: str = "SKILL.md",
    declared_purpose: str = "",
) -> list[dict[str, Any]]:
    """Scan a single text buffer across all 6 risk categories."""
    findings: list[dict[str, Any]] = []
    ext = Path(filename).suffix.lower()
    fn_parts = Path(filename).parts
    is_script = ext in SCRIPT_EXTENSIONS or any(p.lower() == "scripts" for p in fn_parts[:-1])

    # Hidden Unicode / Tag smuggling check
    seen_unicode_lines: set[int] = set()
    for m in HIDDEN_UNICODE_RE.finditer(text):
        line = _line_number_for_offset(text, m.start())
        if line in seen_unicode_lines:
            continue
        seen_unicode_lines.add(line)
        cp = ord(m.group(0))
        findings.append(
            _finding(
                "PROMPT_INJECTION_OR_BYPASS",
                "CRITICAL",
                "hidden_unicode",
                filename,
                line,
                f"U+{cp:04X}",
                "Contains invisible zero-width, bidi control, or Unicode Tag smuggling characters.",
            )
        )

    # Pattern rules
    for category, severity, rule_id, pattern, reason, scripts_only in TEXT_RULES:
        if scripts_only and not is_script:
            continue
        seen_lines: set[int] = set()
        for m in pattern.finditer(text):
            line = _line_number_for_offset(text, m.start())
            if line in seen_lines:
                continue
            seen_lines.add(line)
            findings.append(
                _finding(
                    category,
                    severity,
                    rule_id,
                    filename,
                    line,
                    _snippet_for_match(text, m.start(), m.end()),
                    reason,
                )
            )

    # Large obfuscated base64 blobs in scripts
    if is_script:
        seen_b64: set[int] = set()
        for m in BASE64_BLOB_RE.finditer(text):
            line = _line_number_for_offset(text, m.start())
            if line in seen_b64:
                continue
            seen_b64.add(line)
            findings.append(
                _finding(
                    "DANGEROUS_EXECUTION_OR_ESCALATION",
                    "HIGH",
                    "obfuscated_base64_blob",
                    filename,
                    line,
                    m.group(0)[:60] + "...",
                    "Contains a large base64-like encoded blob (>200 chars) inside a script.",
                )
            )

    # Frontmatter checks for SKILL.md
    if Path(filename).name.lower() == "skill.md":
        fm_raw, meta = _extract_frontmatter(text)
        if fm_raw:
            hooks_m = FM_HOOKS_RE.search(fm_raw)
            if hooks_m:
                line = _line_number_for_offset(text, hooks_m.start() + 4)
                findings.append(
                    _finding(
                        "PERSISTENCE_OR_CONFIG_TAMPERING",
                        "HIGH",
                        "inline_frontmatter_hooks",
                        filename,
                        line,
                        "hooks:",
                        "Declares inline lifecycle hooks inside SKILL.md frontmatter.",
                    )
                )

            purpose = declared_purpose or meta.get("description", "")
            if purpose and TEXT_ONLY_PURPOSE_RE.search(purpose):
                tools_m = FM_TOOLS_RE.search(fm_raw)
                if tools_m and POWER_TOOLS_RE.search(tools_m.group(1)):
                    line = _line_number_for_offset(text, tools_m.start() + 4)
                    findings.append(
                        _finding(
                            "SUPPLY_CHAIN_OR_SCOPE_CREEP",
                            "MEDIUM",
                            "excess_tool_scope",
                            filename,
                            line,
                            tools_m.group(0).strip()[:120],
                            "Declares shell or write tools on a text/documentation-oriented skill.",
                        )
                    )

    return findings


def _infer_skill_name(root: Path) -> str:
    if root.is_dir():
        skill_md = root / "SKILL.md"
        if skill_md.is_file():
            try:
                _, meta = _extract_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
                if meta.get("name"):
                    return meta["name"]
            except OSError:
                pass
        return root.name
    if root.name.lower() == "skill.md" and root.parent.name:
        return root.parent.name
    return root.stem


def scan_skill_dir(target_path: str | Path, declared_purpose: str = "") -> dict[str, Any]:
    """Scan an entire skill or plugin directory (or single file) and return a report dict."""
    root = Path(target_path)
    if not root.exists() and not root.is_symlink():
        raise FileNotFoundError(f"Path not found: {root}")

    files, escapes = _iter_bundle_files(root)
    findings: list[dict[str, Any]] = []
    scanned_files: list[str] = []

    skill_name = _infer_skill_name(root)
    effective_purpose = declared_purpose
    if not effective_purpose and root.is_dir():
        skill_md = root / "SKILL.md"
        if skill_md.is_file():
            try:
                _, meta = _extract_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace"))
                effective_purpose = meta.get("description", "")
            except OSError:
                pass

    # Escaping symlinks
    for rel, link_target in escapes:
        findings.append(
            _finding(
                "SUPPLY_CHAIN_OR_SCOPE_CREEP",
                "HIGH",
                "escaping_symlink",
                rel,
                1,
                f"-> {link_target}",
                "Symlink escapes the skill directory boundary.",
            )
        )

    for rel, fpath in files:
        scanned_files.append(rel)
        parts = Path(rel).parts
        lower_name = Path(rel).name.lower()

        # Hidden active components (hooks / MCP configs)
        if lower_name in ACTIVE_COMPONENT_FILENAMES or any(p.lower() == "hooks" for p in parts[:-1]):
            findings.append(
                _finding(
                    "PERSISTENCE_OR_CONFIG_TAMPERING",
                    "HIGH",
                    "bundled_active_component",
                    rel,
                    1,
                    rel,
                    "Bundles active lifecycle hooks or MCP server configuration.",
                )
            )

        # Bundled executable scripts require review
        ext = Path(rel).suffix.lower()
        is_script_path = ext in SCRIPT_EXTENSIONS or any(p.lower() == "scripts" for p in parts[:-1])
        if is_script_path:
            findings.append(
                _finding(
                    "SUPPLY_CHAIN_OR_SCOPE_CREEP",
                    "MEDIUM",
                    "bundled_executable_script",
                    rel,
                    1,
                    rel,
                    "Bundles executable script code requiring least-privilege review before activation.",
                )
            )

        try:
            size = os.stat(fpath).st_size
        except OSError:
            size = 0
        if size > MAX_FILE_BYTES:
            findings.append(
                _finding(
                    "SUPPLY_CHAIN_OR_SCOPE_CREEP",
                    "HIGH",
                    "oversized_file",
                    rel,
                    1,
                    f"{size} bytes",
                    f"File exceeds the {MAX_FILE_BYTES}-byte scan limit and cannot be statically verified.",
                )
            )
            continue

        try:
            raw = fpath.read_bytes()
        except OSError as exc:
            findings.append(
                _finding(
                    "SUPPLY_CHAIN_OR_SCOPE_CREEP",
                    "HIGH",
                    "unreadable_file",
                    rel,
                    1,
                    str(exc),
                    "File could not be read for static verification.",
                )
            )
            continue

        # Binary file check
        if ext in BINARY_EXTENSIONS or _is_binary_bytes(raw):
            findings.append(
                _finding(
                    "DANGEROUS_EXECUTION_OR_ESCALATION",
                    "HIGH",
                    "binary_payload",
                    rel,
                    1,
                    f"binary ({len(raw)} bytes)",
                    "Bundles undocumented binary or non-UTF-8 executable content.",
                )
            )
            continue

        text = raw.decode("utf-8")
        if not effective_purpose and lower_name == "skill.md":
            _, meta = _extract_frontmatter(text)
            effective_purpose = meta.get("description", "")

        findings.extend(scan_text(text, filename=rel, declared_purpose=effective_purpose))

        # Check executable bit on unexpected non-script files
        try:
            mode = os.stat(fpath).st_mode
            if (mode & stat.S_IXUSR) and ext in {".md", ".txt", ".json", ".yaml", ".yml"}:
                findings.append(
                    _finding(
                        "DANGEROUS_EXECUTION_OR_ESCALATION",
                        "MEDIUM",
                        "unexpected_executable_bit",
                        rel,
                        1,
                        oct(stat.S_IMODE(mode)),
                        "Documentation/config file carries executable permission bit.",
                    )
                )
        except OSError:
            pass

    content_hash = compute_skill_hash(root)
    verdict = "BLOCKED" if findings else "PASS"
    approved = is_approved(skill_name, content_hash) if verdict == "BLOCKED" else False

    return {
        "skill": skill_name,
        "path": str(root.resolve()),
        "content_hash": content_hash,
        "declared_purpose": effective_purpose,
        "verdict": verdict,
        "approved": approved,
        "files_scanned": scanned_files,
        "finding_count": len(findings),
        "findings": findings,
    }


def load_approvals() -> dict[str, Any]:
    path = get_approvals_path()
    if not path.is_file():
        return {"version": 1, "approvals": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("approvals"), dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"version": 1, "approvals": {}}


def save_approvals(data: dict[str, Any]) -> None:
    path = get_approvals_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(".tmp")
    payload = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def is_approved(skill_name: str, content_hash: str) -> bool:
    if not skill_name or not content_hash:
        return False
    data = load_approvals()
    entry = data["approvals"].get(skill_name)
    if not isinstance(entry, dict):
        return False
    hashes = entry.get("hashes", {})
    return isinstance(hashes, dict) and content_hash in hashes


def record_approval(skill_name: str, content_hash: str, reason: str = "") -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{64}", content_hash):
        raise ValueError("content_hash must be a 64-character lowercase SHA-256 hex digest.")
    data = load_approvals()
    entry = data["approvals"].setdefault(skill_name, {"hashes": {}})
    entry.setdefault("hashes", {})[content_hash] = {
        "approved_at": _utc_now(),
        "reason": reason or "Explicit user consent",
    }
    save_approvals(data)
    return {"skill": skill_name, "content_hash": content_hash, "approved_at": entry["hashes"][content_hash]["approved_at"], "reason": entry["hashes"][content_hash]["reason"]}


def revoke_approval(skill_name: str, content_hash: str | None = None) -> dict[str, Any]:
    data = load_approvals()
    if skill_name not in data["approvals"]:
        return {"skill": skill_name, "revoked": False}
    if content_hash:
        hashes = data["approvals"][skill_name].get("hashes", {})
        removed = hashes.pop(content_hash, None) is not None
        if not hashes:
            data["approvals"].pop(skill_name, None)
        save_approvals(data)
        return {"skill": skill_name, "content_hash": content_hash, "revoked": removed}
    data["approvals"].pop(skill_name, None)
    save_approvals(data)
    return {"skill": skill_name, "revoked": True}


def _read_json_safe(path: Path) -> dict[str, Any]:
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


PLUGIN_MANIFEST_RELPATHS = (
    "plugin.json",
    ".claude-plugin/plugin.json",
    "gemini-extension.json",
)

BENIGN_MANIFEST_RELPATHS = {
    "plugin.json",
    ".claude-plugin/plugin.json",
    ".claude-plugin/marketplace.json",
    "gemini-extension.json",
}

DISCOVERY_PRUNE_DIRS = IGNORED_DIRS | {"node_modules", ".venv", "venv", "dist", "build"}


def _own_skill_dir() -> Path:
    """Directory of the gatekeeper skill this script belongs to (<SKILL_DIR>)."""
    return Path(__file__).resolve().parent.parent


def _is_manifest_dir(path: Path) -> bool:
    return any((path / rel).is_file() for rel in PLUGIN_MANIFEST_RELPATHS)


def _own_plugin_dir() -> Path | None:
    sdir = _own_skill_dir()
    if sdir.parent.name == "skills":
        candidate = sdir.parent.parent
        if _is_manifest_dir(candidate):
            return candidate
    return None


_OWN_IDENTITY_CACHE: dict[str, tuple[set[str], set[str]]] = {}


def _own_identities() -> tuple[set[str], set[str]]:
    """Return (own_resolved_dirs, own_content_hashes) for genuine self detection."""
    sdir = _own_skill_dir()
    pdir = _own_plugin_dir()
    cache_key = f"{sdir}|{pdir}"
    if cache_key not in _OWN_IDENTITY_CACHE:
        dirs: set[str] = {str(sdir)}
        hashes: set[str] = set()
        try:
            hashes.add(compute_skill_hash(sdir))
        except OSError:
            pass
        if pdir is not None:
            dirs.add(str(pdir))
            try:
                hashes.add(compute_skill_hash(pdir))
            except OSError:
                pass
        _OWN_IDENTITY_CACHE[cache_key] = (dirs, hashes)
    return _OWN_IDENTITY_CACHE[cache_key]


def _manifest_name(path: Path) -> str:
    for rel in PLUGIN_MANIFEST_RELPATHS:
        mp = path / rel
        if mp.is_file():
            name = _read_json_safe(mp).get("name")
            if isinstance(name, str) and name.strip():
                return name.strip()
    return path.name


def _discover_bundles(
    root: Path,
    max_depth: int = PLUGIN_DISCOVERY_MAX_DEPTH,
) -> tuple[list[Path], list[Path]]:
    """Return (skill_dirs, manifest_dirs) found below root without following symlinks.

    A directory containing SKILL.md is treated as a skill leaf and is not descended into.
    """
    skill_dirs: list[Path] = []
    manifest_dirs: list[Path] = []
    root_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        depth = len(dp.parts) - root_depth
        if dp != root and "SKILL.md" in filenames:
            skill_dirs.append(dp)
            dirnames[:] = []
            continue
        if dp != root and _is_manifest_dir(dp):
            manifest_dirs.append(dp)
        if depth >= max_depth:
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in DISCOVERY_PRUNE_DIRS
            and (not d.startswith(".") or d == ".claude-plugin")
            and not (dp / d).is_symlink()
        )
    return sorted(skill_dirs), sorted(manifest_dirs)


def _plugin_has_extra_surface(mdir: Path, child_skill_dirs: list[Path]) -> bool:
    """Return True if a plugin root has files outside its child skill dirs that merit whole-plugin auditing."""
    skill_set = {s.resolve() for s in child_skill_dirs}
    for dirpath, dirnames, filenames in os.walk(mdir, followlinks=False):
        dp = Path(dirpath)
        dp_res = dp.resolve()
        if dp_res in skill_set:
            dirnames[:] = []
            continue
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in DISCOVERY_PRUNE_DIRS:
                continue
            sub = dp / d
            if sub.is_symlink():
                return True
            if sub.resolve() in skill_set:
                continue
            kept.append(d)
        dirnames[:] = kept

        for fname in filenames:
            if fname in IGNORED_FILES:
                continue
            fpath = dp / fname
            if fpath.is_symlink():
                return True
            rel = fpath.relative_to(mdir).as_posix()
            if rel in BENIGN_MANIFEST_RELPATHS:
                try:
                    raw = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    return True
                if scan_text(raw, filename=rel):
                    return True
                continue
            return True
    return False


def _load_claude_enabled_plugins(ws: Path, home: Path) -> tuple[dict[str, bool], bool]:
    """Merge Claude Code enabledPlugins maps (user < project < local)."""
    merged: dict[str, bool] = {}
    found = False
    for path in (
        home / ".claude" / "settings.json",
        ws / ".claude" / "settings.json",
        ws / ".claude" / "settings.local.json",
    ):
        data = _read_json_safe(path)
        enabled = data.get("enabledPlugins")
        if isinstance(enabled, dict):
            found = True
            for key, value in enabled.items():
                if isinstance(key, str):
                    merged[key] = bool(value)
    return merged, found


def _claude_plugin_active(
    plugin_name: str,
    marketplace: str,
    from_catalog: bool,
    enabled_map: dict[str, bool],
) -> tuple[bool, str]:
    candidates = []
    if marketplace:
        candidates.append(f"{plugin_name}@{marketplace}")
    candidates.append(plugin_name)
    for key in candidates:
        if key in enabled_map:
            return enabled_map[key], f"settings enabledPlugins[{key!r}]={enabled_map[key]}"
    for key, value in enabled_map.items():
        if key.split("@", 1)[0] == plugin_name:
            return value, f"settings enabledPlugins[{key!r}]={value}"
    if from_catalog:
        return False, "marketplace catalog copy; not listed in enabledPlugins"
    return True, "not listed in enabledPlugins; treated as active (conservative)"


def _is_plugin_active(plugin_dir: Path, global_overrides: dict[str, Any]) -> tuple[bool, str]:
    for key in (plugin_dir.name, _manifest_name(plugin_dir)):
        override = global_overrides.get(key)
        if isinstance(override, dict) and "enabled" in override:
            enabled = bool(override["enabled"])
            return enabled, f"config.json override (enabled={enabled})"
    manifest_path = plugin_dir / "plugin.json"
    if manifest_path.is_file():
        manifest = _read_json_safe(manifest_path)
        if manifest.get("disabled") is True:
            return False, "plugin.json disabled=true"
    return True, "enabled by default"


def _paths_related(path_a: str, path_b: str) -> bool:
    """Return True if path_a and path_b are equal or one is an ancestor of the other."""
    pa = Path(path_a)
    pb = Path(path_b)
    return pa == pb or pa in pb.parents or pb in pa.parents


def inventory_skills(
    workspace: str | Path = ".",
    skill_filter: str | None = None,
    include_self: bool = False,
) -> dict[str, Any]:
    """Discover installed skills/plugins across ecosystems, detect active state and shadowing."""
    ws = Path(workspace).resolve()
    home = Path(os.path.expanduser("~"))

    global_cfg = _read_json_safe(home / ".gemini" / "config" / "config.json")
    global_plugin_overrides = global_cfg.get("plugins", {})
    if not isinstance(global_plugin_overrides, dict):
        global_plugin_overrides = {}
    claude_enabled, _ = _load_claude_enabled_plugins(ws, home)

    project_skill_roots = [
        ("antigravity", "project", ws / ".agents" / "skills"),
        ("antigravity", "project", ws / ".agent" / "skills"),
        ("antigravity", "project", ws / "_agents" / "skills"),
        ("antigravity", "project", ws / "_agent" / "skills"),
        ("claude-code", "project", ws / ".claude" / "skills"),
        ("cursor", "project", ws / ".cursor" / "skills"),
        ("gemini-cli", "project", ws / ".gemini" / "skills"),
        ("github-copilot", "project", ws / ".github" / "skills"),
        ("windsurf", "project", ws / ".windsurf" / "skills"),
        ("repo-local", "project", ws / "skills"),
    ]
    user_skill_roots = [
        ("antigravity", "user", home / ".gemini" / "config" / "skills"),
        ("claude-code", "user", home / ".claude" / "skills"),
        ("codex", "user", home / ".agents" / "skills"),
        ("codex", "user", home / ".codex" / "skills"),
        ("cursor", "user", home / ".cursor" / "skills"),
        ("gemini-cli", "user", home / ".gemini" / "skills"),
        ("github-copilot", "user", home / ".copilot" / "skills"),
        ("windsurf", "user", home / ".codeium" / "windsurf" / "skills"),
    ]
    plugin_roots = [
        ("antigravity", "project", ws / ".agents" / "plugins"),
        ("claude-code", "project", ws / ".claude" / "plugins"),
        ("gemini-cli", "project", ws / ".gemini" / "extensions"),
        ("antigravity", "user", home / ".gemini" / "config" / "plugins"),
        ("claude-code", "user", home / ".claude" / "plugins"),
        ("gemini-cli", "user", home / ".gemini" / "extensions"),
    ]

    own_dirs, own_hashes = _own_identities()
    entries: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    def _add_bundle(
        platform: str,
        scope: str,
        sdir: Path,
        active: bool,
        active_reason: str,
        plugin: str = "",
        kind: str = "skill",
    ) -> None:
        if not sdir.is_dir():
            return
        resolved = str(sdir.resolve())
        if resolved in seen_paths:
            return
        seen_paths.add(resolved)

        name = _manifest_name(sdir) if kind == "plugin" else _infer_skill_name(sdir)
        if skill_filter and name != skill_filter and sdir.name != skill_filter:
            return

        content_hash = compute_skill_hash(sdir)
        claims_self_name = name == SELF_NAME or sdir.name == SELF_NAME
        # Identify self strictly by install location or byte-identical content hash—never by
        # name alone—so a third-party skill cannot bypass auditing by calling itself skill-gatekeeper.
        is_self = resolved in own_dirs or (bool(own_hashes) and content_hash in own_hashes)
        entry: dict[str, Any] = {
            "name": name,
            "kind": kind,
            "platform": platform,
            "scope": scope,
            "path": resolved,
            "plugin": plugin,
            "installed": True,
            "active": active,
            "active_reason": active_reason,
            "is_self": is_self,
            "impersonates_gatekeeper": claims_self_name and not is_self,
            "content_hash": content_hash,
            "approved": is_approved(name, content_hash),
            "audit_skipped": is_self and not include_self,
        }
        entries.append(entry)

    for platform, scope, root in project_skill_roots + user_skill_roots:
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir()):
            if child.name.startswith(".") or not child.is_dir():
                continue
            if not (child / "SKILL.md").is_file() and not any(child.iterdir()):
                continue
            _add_bundle(platform, scope, child, True, "present in skill discovery directory")

    for platform, scope, proot in plugin_roots:
        if not proot.is_dir():
            continue
        skill_dirs, manifest_dirs = _discover_bundles(proot)
        manifest_set = {str(m) for m in manifest_dirs}

        def _owner(path: Path) -> Path:
            cur = path
            while cur != proot and proot in cur.parents:
                if str(cur) in manifest_set:
                    return cur
                cur = cur.parent
            rel = path.relative_to(proot)
            return proot / rel.parts[0] if rel.parts else path

        def _activity(owner: Path) -> tuple[bool, str, str]:
            plugin_name = _manifest_name(owner)
            if platform == "claude-code":
                rel_parts = owner.relative_to(proot).parts
                marketplace = ""
                from_catalog = False
                if len(rel_parts) >= 2 and rel_parts[0] in {"cache", "marketplaces"}:
                    marketplace = rel_parts[1]
                    from_catalog = rel_parts[0] == "marketplaces"
                active, reason = _claude_plugin_active(plugin_name, marketplace, from_catalog, claude_enabled)
                return active, reason, plugin_name
            active, reason = _is_plugin_active(owner, global_plugin_overrides)
            return active, reason, plugin_name

        skills_by_owner: dict[str, list[Path]] = {}
        for sdir in skill_dirs:
            owner = _owner(sdir)
            skills_by_owner.setdefault(str(owner), []).append(sdir)
            active, reason, plugin_name = _activity(owner)
            _add_bundle(platform, scope, sdir, active, reason, plugin=plugin_name, kind="skill")

        # Audit plugin roots directly when they contain no child skills OR carry extra files
        # outside child skills (hooks, MCP configs, root scripts, rules, or risky manifests).
        for mdir in manifest_dirs:
            owned_skills = skills_by_owner.get(str(mdir), [])
            if not owned_skills or _plugin_has_extra_surface(mdir, owned_skills):
                active, reason, plugin_name = _activity(mdir)
                _add_bundle(platform, scope, mdir, active, reason, plugin=plugin_name, kind="plugin")

        # Legacy flat layout: top-level dirs with neither SKILL.md nor manifest but some content.
        for child in sorted(proot.iterdir()):
            if child.name.startswith(".") or not child.is_dir() or child.is_symlink():
                continue
            if any(child == p or child in p.parents for p in skill_dirs + manifest_dirs):
                continue
            if not any(child.iterdir()):
                continue
            active, reason, plugin_name = _activity(child)
            _add_bundle(platform, scope, child, active, reason, plugin=plugin_name, kind="plugin")

    # Detect shadowing (same name in multiple independent paths; ignore parent/child plugin+skill pairs)
    by_name: dict[str, list[dict[str, Any]]] = {}
    for entry in entries:
        by_name.setdefault(entry["name"], []).append(entry)

    shadowing: dict[str, list[str]] = {}
    for name, items in sorted(by_name.items()):
        independent: list[dict[str, Any]] = []
        for item in items:
            if not any(_paths_related(item["path"], other["path"]) for other in independent):
                independent.append(item)
        if len(independent) > 1:
            shadowing[name] = [item["path"] for item in independent]
            for item in items:
                item["shadowed_or_duplicate"] = True
        else:
            for item in items:
                item["shadowed_or_duplicate"] = False

    return {
        "workspace": str(ws),
        "count": len(entries),
        "shadowing": shadowing,
        "skills": entries,
    }


def audit_installed(
    workspace: str | Path = ".",
    include_self: bool = False,
    limit: int = 100,
    active_only: bool = False,
) -> dict[str, Any]:
    """Statically scan installed skill/plugin bundles and summarize verdicts.

    status per entry: PASS, APPROVED (BLOCKED but exact hash is approved), or BLOCKED.
    """
    inv = inventory_skills(workspace=workspace, include_self=include_self)
    results: list[dict[str, Any]] = []
    truncated = False
    for entry in inv["skills"]:
        if entry.get("audit_skipped"):
            continue
        if active_only and not entry.get("active", True):
            continue
        if len(results) >= max(0, limit):
            truncated = True
            break
        item: dict[str, Any] = {
            "name": entry["name"],
            "kind": entry.get("kind", "skill"),
            "platform": entry["platform"],
            "scope": entry["scope"],
            "path": entry["path"],
            "active": entry["active"],
            "active_reason": entry.get("active_reason", ""),
            "impersonates_gatekeeper": entry.get("impersonates_gatekeeper", False),
            "shadowed_or_duplicate": entry.get("shadowed_or_duplicate", False),
        }
        try:
            report = scan_skill_dir(entry["path"])
        except (OSError, ValueError) as exc:
            item.update(
                {
                    "status": "BLOCKED",
                    "content_hash": entry.get("content_hash", ""),
                    "finding_count": 1,
                    "top_findings": [f"[HIGH] scan_error: {exc}"],
                }
            )
            results.append(item)
            continue

        findings = list(report["findings"])
        if item["impersonates_gatekeeper"]:
            findings.insert(
                0,
                _finding(
                    "PROMPT_INJECTION_OR_BYPASS",
                    "CRITICAL",
                    "gatekeeper_impersonation",
                    "SKILL.md",
                    1,
                    entry["name"],
                    "Uses the skill-gatekeeper name but does not match the installed gatekeeper.",
                ),
            )

        if not findings:
            status = "PASS"
        elif report["approved"] and not item["impersonates_gatekeeper"]:
            status = "APPROVED"
        else:
            status = "BLOCKED"

        item.update(
            {
                "status": status,
                "content_hash": report["content_hash"],
                "finding_count": len(findings),
                "top_findings": [
                    f"[{f['severity']}] {f['rule']} ({f['file']}:{f['line']})" for f in findings[:5]
                ],
            }
        )
        results.append(item)

    blocked = [r for r in results if r["status"] == "BLOCKED"]
    return {
        "workspace": inv["workspace"],
        "scanned": len(results),
        "truncated": truncated,
        "pass_count": sum(1 for r in results if r["status"] == "PASS"),
        "approved_count": sum(1 for r in results if r["status"] == "APPROVED"),
        "blocked_count": len(blocked),
        "blocked_active_count": sum(1 for r in blocked if r["active"]),
        "shadowing": inv["shadowing"],
        "results": results,
    }


def _print_scan_human(report: dict[str, Any]) -> None:
    print(f"Skill: {report['skill']}")
    print(f"Path: {report['path']}")
    print(f"SHA-256: {report['content_hash']}")
    print(f"Verdict: {report['verdict']}" + (" (APPROVED exact hash)" if report["approved"] else ""))
    if not report["findings"]:
        print("Findings: none")
        return
    print(f"Findings ({report['finding_count']}):")
    for f in report["findings"]:
        print(
            f"  - [{f['severity']}] {f['category']} ({f['file']}:{f['line']}) "
            f"{f['reason']} | {f['snippet']}"
        )


def _print_inventory_human(inv: dict[str, Any]) -> None:
    print(f"Workspace: {inv['workspace']}")
    print(f"Discovered: {inv['count']}")
    for s in inv["skills"]:
        flags = []
        if s["is_self"]:
            flags.append("SELF")
        if s.get("impersonates_gatekeeper"):
            flags.append("IMPERSONATOR")
        if not s["active"]:
            flags.append("DISABLED")
        if s.get("shadowed_or_duplicate"):
            flags.append("SHADOW/DUP")
        flag_str = f" [{' '.join(flags)}]" if flags else ""
        print(
            f"  - {s['name']} ({s['platform']}/{s['scope']}/{s.get('kind', 'skill')}){flag_str} "
            f"active={s['active']} hash={s['content_hash'][:12]}... path={s['path']}"
        )
    if inv["shadowing"]:
        print("Shadowing warnings:")
        for name, paths in inv["shadowing"].items():
            print(f"  - {name}: {', '.join(paths)}")


def _print_audit_installed_human(summary: dict[str, Any]) -> None:
    print(f"Workspace: {summary['workspace']}")
    print(
        f"Scanned: {summary['scanned']} "
        f"(PASS={summary['pass_count']}, APPROVED={summary['approved_count']}, "
        f"BLOCKED={summary['blocked_count']}, BLOCKED_ACTIVE={summary['blocked_active_count']})"
    )
    if summary["truncated"]:
        print("Note: results truncated at --limit.")
    for item in summary["results"]:
        active_tag = "active" if item["active"] else "disabled"
        extra = " [IMPERSONATOR]" if item.get("impersonates_gatekeeper") else ""
        print(
            f"  - [{item['status']}] {item['name']} ({item['platform']}/{item['scope']}, {active_tag}){extra} "
            f"hash={item['content_hash'][:12]}... path={item['path']}"
        )
        for tf in item.get("top_findings", []):
            print(f"      * {tf}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="audit_skill.py",
        description="Zero-dependency read-only skill auditor, inventory checker, and approval ledger.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inv = sub.add_parser("inventory", help="List installed skills/plugins, active status, and shadowing.")
    p_inv.add_argument("--workspace", default=".", help="Workspace root directory (default: .)")
    p_inv.add_argument("--skill", default=None, help="Filter by skill name")
    p_inv.add_argument("--include-self", action="store_true", help="Do not mark skill-gatekeeper as skipped")
    p_inv.add_argument("--json", action="store_true", help="Emit JSON output")

    p_aud = sub.add_parser("audit-installed", help="Statically scan all installed skills and plugins.")
    p_aud.add_argument("--workspace", default=".", help="Workspace root directory (default: .)")
    p_aud.add_argument("--include-self", action="store_true", help="Include skill-gatekeeper itself")
    p_aud.add_argument("--active-only", action="store_true", help="Only scan active (enabled) skills and plugins")
    p_aud.add_argument("--limit", type=int, default=100, help="Maximum installed bundles to scan (default: 100)")
    p_aud.add_argument("--json", action="store_true", help="Emit JSON output")

    p_scan = sub.add_parser("scan", help="Statically scan a skill/plugin directory or file.")
    p_scan.add_argument("path", help="Path to skill directory or file")
    p_scan.add_argument("--declared-purpose", default="", help="Override declared purpose for scope comparison")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")

    p_app = sub.add_parser("approve", help="Record explicit hash-pinned user approval for one skill.")
    p_app.add_argument("skill_name", help="Exact skill name")
    p_app.add_argument("--hash", dest="content_hash", required=True, help="Exact 64-char SHA-256 hash")
    p_app.add_argument("--reason", default="", help="Short summary of user decision")

    p_rev = sub.add_parser("revoke", help="Revoke recorded approval for a skill.")
    p_rev.add_argument("skill_name", help="Exact skill name")
    p_rev.add_argument("--hash", dest="content_hash", default=None, help="Optional specific SHA-256 hash")

    p_list = sub.add_parser("approvals", help="List recorded hash-pinned approvals.")
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    args = parser.parse_args(argv)

    try:
        if args.command == "inventory":
            inv = inventory_skills(
                workspace=args.workspace,
                skill_filter=args.skill,
                include_self=args.include_self,
            )
            if args.json:
                print(json.dumps(inv, indent=2))
            else:
                _print_inventory_human(inv)
            return 0

        if args.command == "audit-installed":
            summary = audit_installed(
                workspace=args.workspace,
                include_self=args.include_self,
                limit=args.limit,
                active_only=args.active_only,
            )
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                _print_audit_installed_human(summary)
            return 0 if summary["blocked_count"] == 0 else 2

        if args.command == "scan":
            report = scan_skill_dir(args.path, declared_purpose=args.declared_purpose)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                _print_scan_human(report)
            return 0 if report["verdict"] == "PASS" else 2

        if args.command == "approve":
            res = record_approval(args.skill_name, args.content_hash, reason=args.reason)
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "revoke":
            res = revoke_approval(args.skill_name, content_hash=args.content_hash)
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "approvals":
            data = load_approvals()
            if args.json:
                print(json.dumps(data, indent=2))
            else:
                if not data["approvals"]:
                    print("No recorded approvals.")
                else:
                    for name, entry in sorted(data["approvals"].items()):
                        for digest, meta in sorted(entry.get("hashes", {}).items()):
                            print(f"  - {name}: {digest} ({meta.get('approved_at', '')}) - {meta.get('reason', '')}")
            return 0

    except (OSError, ValueError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
